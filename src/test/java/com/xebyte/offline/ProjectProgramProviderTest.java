package com.xebyte.offline;

import com.xebyte.core.AmbiguousProgramException;
import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.EndpointDef;
import com.xebyte.core.ProgramScriptService;
import com.xebyte.core.ProjectProgramProvider;
import com.xebyte.core.Response;
import com.xebyte.core.UnsavedRecoveryException;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.framework.data.DomainFileProxy;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;
import ghidra.util.ReadOnlyException;
import ghidra.util.task.TaskMonitor;
import org.junit.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * The program model both servers now share: how a name resolves, and what closing does
 * with unsaved edits.
 *
 * <p>Before the two providers shared a base, headless resolved only bare names of
 * programs someone had explicitly opened (so {@code program=/fw/gnutrue} and any
 * unopened project file answered "Program not found"), {@code close_program save=true}
 * released without saving, and {@code switch_program} reported success while doing
 * nothing. The GUI's {@code save=false} still saved, through the cache release.
 */
public class ProjectProgramProviderTest {

    /** A provider over a mocked project; nothing GUI- or headless-specific. */
    private static class Fixture extends ProjectProgramProvider {
        final Project project;
        final ProjectData data;

        final List<DomainFile> files = new java.util.ArrayList<>();

        Fixture() {
            super(null, true);
            project = mock(Project.class);
            data = mock(ProjectData.class);
            when(project.getProjectData()).thenReturn(data);
            // One flat folder holding every file: enough for a search by name.
            DomainFolder root = mock(DomainFolder.class);
            when(root.getFiles()).thenAnswer(inv -> files.toArray(new DomainFile[0]));
            when(root.getFolders()).thenReturn(new DomainFolder[0]);
            when(data.getRootFolder()).thenReturn(root);
        }

        @Override
        protected Project project() {
            return project;
        }

        @Override
        public Program getCurrentProgram() {
            return null;
        }

        @Override
        public void setCurrentProgram(Program program) {
        }

        /** A project file at {@code path} whose open yields a fresh mocked program. */
        Program file(String path) throws Exception {
            Program p = programAt(path);
            DomainFile df = p.getDomainFile();
            when(df.getDomainObject(any(), anyBoolean(), anyBoolean(), any())).thenReturn(p);
            when(data.getFile(path)).thenReturn(df);
            files.add(df);
            return p;
        }
    }

    private static Program programAt(String path) {
        Program p = mock(Program.class);
        DomainFile df = mock(DomainFile.class);
        when(df.getPathname()).thenReturn(path);
        when(df.getName()).thenReturn(path.substring(path.lastIndexOf('/') + 1));
        when(p.getDomainFile()).thenReturn(df);
        when(p.getName()).thenReturn(path.substring(path.lastIndexOf('/') + 1));
        return p;
    }

    // ------------------------------------------------------------------ match

    @Test
    public void exactPathWinsOverSameNameElsewhere() {
        Program v1 = programAt("/1.10/D2Common.dll");
        Program v2 = programAt("/1.13d/D2Common.dll");
        assertSame(v2, ProjectProgramProvider.match(List.of(v1, v2), "/1.13d/D2Common.dll"));
    }

    @Test
    public void bareNameShared_byTwoVersionsIsAmbiguousNotAGuess() {
        Program v1 = programAt("/1.10/D2Common.dll");
        Program v2 = programAt("/1.13d/D2Common.dll");
        try {
            ProjectProgramProvider.match(List.of(v1, v2), "D2Common.dll");
            fail("two programs share the name; picking one sends writes to a guess");
        } catch (AmbiguousProgramException e) {
            assertEquals(List.of("/1.10/D2Common.dll", "/1.13d/D2Common.dll"), e.candidates());
            assertTrue(e.getMessage(), e.getMessage().contains("full project path"));
        }
    }

    @Test
    public void exactNameBeatsASubstringNeighbour() {
        Program gnu = programAt("/fw/gnu");
        Program gnutrue = programAt("/fw/gnutrue");
        assertSame(gnu, ProjectProgramProvider.match(List.of(gnutrue, gnu), "gnu"));
    }

    @Test
    public void substringOnlyWhenUnique() {
        Program a = programAt("/fw/gnutrue");
        Program b = programAt("/fw/gnufalse");
        assertSame(a, ProjectProgramProvider.match(List.of(a), "true"));
        assertThrows(AmbiguousProgramException.class,
            () -> ProjectProgramProvider.match(List.of(a, b), "gnu"));
    }

    @Test
    public void pathNeverSubstringMatches() {
        Program orig = programAt("/Mods/D2Common.dll.orig");
        assertNull(ProjectProgramProvider.match(List.of(orig), "/Mods/D2Common.dll"));
    }

    // -------------------------------------------------------------- resolution

    @Test
    public void unopenedProjectFileOpensOnDemandByPath() throws Exception {
        Fixture f = new Fixture();
        Program p = f.file("/fw/gnutrue");
        assertSame(p, f.getProgram("/fw/gnutrue"));
        assertEquals(1, f.getAllOpenPrograms().length);
        // ...and a second lookup is served from the cache, not re-opened.
        assertSame(p, f.getProgram("gnutrue"));
        verify(p.getDomainFile(), times(1)).getDomainObject(any(), anyBoolean(), anyBoolean(), any());
    }

    @Test
    public void projectFileBeatsASubstringOfAnOpenProgram() throws Exception {
        Fixture f = new Fixture();
        Program gnutrue = f.file("/gnutrue");
        Program gnu = f.file("/gnu");
        assertSame(gnutrue, f.getProgram("/gnutrue"));
        assertSame("'gnu' names the file gnu, not the open gnutrue", gnu, f.getProgram("gnu"));
    }

    @Test
    public void aBareNameTwoProjectFilesShareIsAmbiguousEvenWithOneOpen() throws Exception {
        // Found live: with /fw/gnutrue open, "gnutrue" silently meant it, although
        // /other/gnutrue sits in the same project. What is open must not decide.
        Fixture f = new Fixture();
        f.file("/fw/gnutrue");
        f.file("/other/gnutrue");
        f.getProgram("/fw/gnutrue");

        AmbiguousProgramException e =
            assertThrows(AmbiguousProgramException.class, () -> f.getProgram("gnutrue"));
        assertEquals(List.of("/fw/gnutrue", "/other/gnutrue"), e.candidates());
    }

    @Test
    public void aRootFileGetsNoPriorityOverASameNamedOneDeeper() throws Exception {
        Fixture f = new Fixture();
        f.file("/x");
        f.file("/sub/x");
        assertThrows(AmbiguousProgramException.class, () -> f.getProgram("x"));
    }

    @Test
    public void unknownNameIsNull() {
        assertNull(new Fixture().getProgram("nope"));
    }

    // ----------------------------------------------------------------- closing

    @Test
    public void closeWithSaveSavesUnsavedEdits() throws Exception {
        Fixture f = new Fixture();
        Program p = f.file("/fw/a");
        // Stub before opening: once any test in this JVM has built the services, every open
        // queues the tree registry's adopt hook, which reads this mock from another thread.
        // A stub racing that read lands on the wrong method (Mockito WrongTypeOfReturnValue).
        when(p.isChanged()).thenReturn(true);
        f.getProgram("/fw/a");

        assertTrue(f.closeProgram(p, true));
        verify(p.getDomainFile()).save(any(TaskMonitor.class));
        verify(p).release(any());
        assertEquals(0, f.getAllOpenPrograms().length);
    }

    @Test
    public void closeWithoutSaveDiscards() throws Exception {
        Fixture f = new Fixture();
        Program p = f.file("/fw/a");
        when(p.isChanged()).thenReturn(true);
        f.getProgram("/fw/a");

        assertTrue(f.releaseCachedProgram("/fw/a", false));
        verify(p.getDomainFile(), never()).save(any(TaskMonitor.class));
        verify(p).release(any());
    }

    @Test
    public void closeByPathIsExact() throws Exception {
        Fixture f = new Fixture();
        Program target = f.file("/Mods/D2Common.dll");
        Program orig = f.file("/Mods/D2Common.dll.orig");
        f.getProgram("/Mods/D2Common.dll");
        f.getProgram("/Mods/D2Common.dll.orig");

        assertTrue(f.closeProgramByPath("/Mods/D2Common.dll"));
        verify(target).release(any());
        verify(orig, never()).release(any());
        assertArrayEquals(new Program[] {orig}, f.getAllOpenPrograms());
    }

    // ---------------------------------------------------------------- eviction

    /** Opens {@code count} clean programs, as a read-only sweep by another client does. */
    private static List<Program> sweep(Fixture f, String folder, int count) throws Exception {
        List<Program> opened = new java.util.ArrayList<>();
        for (int i = 0; i < count; i++) {
            opened.add(f.file(folder + "/p" + i));
            f.getProgram(folder + "/p" + i);
        }
        return opened;
    }

    /** An edited in-memory copy of a versioned file that is not checked out. */
    private static Program editedCopy(Fixture f, String path) throws Exception {
        Program p = f.file(path);
        DomainFileProxy proxy = mock(DomainFileProxy.class);
        when(proxy.getPathname()).thenReturn(path);
        doThrow(new ReadOnlyException("Location does not exist for a save operation!"))
            .when(proxy).save(any(TaskMonitor.class));
        when(p.getDomainFile()).thenReturn(proxy);
        when(p.isChanged()).thenReturn(true);
        return p;
    }

    @Test
    public void evictionSavesAndReleasesAChangedProgram() throws Exception {
        Fixture f = new Fixture();
        Program edited = f.file("/fw/edited");
        DomainFile file = edited.getDomainFile();
        AtomicBoolean changed = new AtomicBoolean(true);
        when(edited.isChanged()).thenAnswer(inv -> changed.get());
        doAnswer(inv -> {
            changed.set(false);
            return null;
        }).when(file).save(any(TaskMonitor.class));
        f.getProgram("/fw/edited");

        sweep(f, "/sweep", ProjectProgramProvider.MAX_CACHED_PROGRAMS);

        verify(file).save(any(TaskMonitor.class));
        verify(edited).release(any());
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, f.getAllOpenPrograms().length);
    }

    /** Found live: a read-only sweep over 19 programs evicted another client's edited one. */
    @Test
    public void evictionKeepsEditsItCannotSaveAndEvictsTheNextProgramInstead() throws Exception {
        Fixture f = new Fixture();
        Program edited = editedCopy(f, "/Mods/D2Common.dll");
        f.getProgram("/Mods/D2Common.dll");

        List<Program> clean = sweep(f, "/sweep", 2 * ProjectProgramProvider.MAX_CACHED_PROGRAMS);

        verify(edited, never()).release(any());
        assertSame(edited, f.getProgram("/Mods/D2Common.dll"));
        verify(clean.get(0)).release(any());
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, f.getAllOpenPrograms().length);

        assertTrue("save=false still discards", f.closeProgram(edited, false));
        verify(edited).release(any());
    }

    /** A file that looked writable: only the attempt shows that it cannot be saved. */
    @Test
    public void evictionKeepsAProgramWhoseSaveFails() throws Exception {
        Fixture f = new Fixture();
        Program edited = f.file("/fw/edited");
        DomainFile file = edited.getDomainFile();
        when(edited.canSave()).thenReturn(true);
        when(edited.isChanged()).thenReturn(true);
        doThrow(new java.io.IOException("disk full"))
            .when(file).save(any(TaskMonitor.class));
        f.getProgram("/fw/edited");

        sweep(f, "/sweep", ProjectProgramProvider.MAX_CACHED_PROGRAMS);

        verify(file).save(any(TaskMonitor.class));
        verify(edited, never()).release(any());
        assertSame(edited, f.getProgram("/fw/edited"));
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, f.getAllOpenPrograms().length);
    }

    @Test(timeout = 60_000)
    public void evictionExceedsTheCapWhenNothingCanBeSaved() throws Exception {
        Fixture f = new Fixture();
        int count = ProjectProgramProvider.MAX_CACHED_PROGRAMS + 3;
        List<Program> edited = new java.util.ArrayList<>();
        for (int i = 0; i < count; i++) {
            edited.add(editedCopy(f, "/fw/e" + i));
            f.getProgram("/fw/e" + i);
        }

        assertEquals(count, f.getAllOpenPrograms().length);
        for (Program p : edited) {
            verify(p, never()).release(any());
        }

        // Once the edits are gone the cache shrinks back to its cap.
        for (Program p : edited) {
            when(p.isChanged()).thenReturn(false);
        }
        sweep(f, "/sweep", 1);
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, f.getAllOpenPrograms().length);
    }

    /** The save can wait on analysis for seconds; a request may pick the program up meanwhile. */
    @Test
    public void evictionKeepsAProgramRequestedWhileItWasBeingSaved() throws Exception {
        Fixture f = new Fixture();
        Program edited = f.file("/fw/edited");
        DomainFile file = edited.getDomainFile();
        AtomicBoolean changed = new AtomicBoolean(true);
        when(edited.isChanged()).thenAnswer(inv -> changed.get());
        doAnswer(inv -> {
            changed.set(false);
            assertSame(edited, f.getProgram("/fw/edited"));
            return null;
        }).when(file).save(any(TaskMonitor.class));
        f.getProgram("/fw/edited");

        sweep(f, "/sweep", ProjectProgramProvider.MAX_CACHED_PROGRAMS);

        verify(edited, never()).release(any());
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, f.getAllOpenPrograms().length);
    }

    // --------------------------------------------------------------- switching

    @Test
    public void headlessSwitchAmongSeveralSaysItDidNotSwitch() {
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        Program b = programAt("/b.dll");
        provider.trackOpenProgram(programAt("/a.dll"));
        provider.trackOpenProgram(b);

        Response r = new ProgramScriptService(provider, new NoopThreadingStrategy()).switchProgram(b);

        assertTrue("headless keeps no current program, so success would be a lie: " + r,
            r instanceof Response.Err);
        assertTrue(r.toString(), r.toString().contains("program=\\\"/b.dll\\\"")
            || r.toString().contains("program=\"/b.dll\""));
    }

    @Test
    public void switchToAnAmbiguousNameIsRefused() throws Exception {
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.trackOpenProgram(programAt("/1.10/D2Common.dll"));
        provider.trackOpenProgram(programAt("/1.13d/D2Common.dll"));
        AnnotationScanner scanner = new AnnotationScanner(provider, new NoopThreadingStrategy(),
            new ProgramScriptService(provider, new NoopThreadingStrategy()));
        EndpointDef ep = scanner.getEndpoints().stream()
            .filter(e -> e.path().equals("/switch_program")).findFirst().orElseThrow();

        Response r = ep.handler().handle(java.util.Map.of("program", "D2Common.dll"), java.util.Map.of());

        assertTrue(r instanceof Response.Err);
        assertTrue(r.toString(), r.toString().contains("ambiguous"));
    }

    // ------------------------------------------------- open / import / checkin

    private static Map<String, Object> body(Response r) {
        assertTrue("expected Ok: " + r, r instanceof Response.Ok);
        @SuppressWarnings("unchecked")
        Map<String, Object> m = (Map<String, Object>) ((Response.Ok) r).data();
        return m;
    }

    @Test
    public void openProgramNotFoundCarriesDiagnostics() throws Exception {
        Fixture f = new Fixture();
        when(f.project.getName()).thenReturn("proj");
        DomainFolder root = mock(DomainFolder.class);
        DomainFile real = mock(DomainFile.class);
        when(real.getContentType()).thenReturn("Program");
        when(real.getPathname()).thenReturn("/fw/gnutrue");
        when(root.getFiles()).thenReturn(new DomainFile[] {real});
        when(root.getFolders()).thenReturn(new DomainFolder[0]);
        when(f.data.getRootFolder()).thenReturn(root);

        Map<String, Object> out = body(new ProgramScriptService(f, new NoopThreadingStrategy())
            .openProgramFromProject("/fw/gnutrue.typo", false));

        assertEquals(false, out.get("success"));
        @SuppressWarnings("unchecked")
        Map<String, Object> diagnostics = (Map<String, Object>) out.get("diagnostics");
        assertEquals(List.of("/fw/gnutrue"), diagnostics.get("available_program_paths"));
        assertEquals(false, diagnostics.get("project_server_bound"));
    }

    @Test
    public void openProgramWithNoProjectSaysSo() {
        Fixture f = new Fixture() {
            @Override
            protected Project project() {
                return null;
            }
        };
        Response r = new ProgramScriptService(f, new NoopThreadingStrategy()).openProgramFromProject("/a", false);
        assertTrue(r.toString(), r instanceof Response.Err && r.toString().contains("/open_project"));
    }

    @Test
    public void importOfAFileTheFolderAlreadyHoldsOpensItInstead() throws Exception {
        Fixture f = new Fixture();
        Program existing = f.file("/fw/blob.bin");
        DomainFolder folder = mock(DomainFolder.class);
        DomainFile existingFile = existing.getDomainFile();
        when(folder.getFile("blob.bin")).thenReturn(existingFile);
        when(f.data.getFolder("/fw")).thenReturn(folder);

        ProjectProgramProvider.Imported imported =
            f.importFile(new java.io.File("/nonexistent/blob.bin"), "/fw", "", "");

        assertTrue("a second import must not re-import (duplicate name)", imported.reusedExisting());
        assertSame(existing, imported.program());
        assertArrayEquals(new Program[] {existing}, f.getAllOpenPrograms());
    }

    @Test
    public void projectInfoIsTheSameShapeWithoutAGui() throws Exception {
        Fixture f = new Fixture();
        when(f.project.getName()).thenReturn("proj");
        when(f.data.getFileCount()).thenReturn(3);
        f.file("/fw/a");
        f.getProgram("/fw/a");

        Map<String, Object> out = body(new ProgramScriptService(f, new NoopThreadingStrategy()).getProjectInfo());

        assertEquals(true, out.get("has_project"));
        assertEquals("proj", out.get("project_name"));
        assertEquals(3, out.get("file_count"));
        assertEquals(false, out.get("project_server_bound"));
        assertEquals(List.of("/fw/a"), out.get("open_programs"));
        assertFalse("running_tools is GUI-only", out.containsKey("running_tools"));
    }

    // ---------------------------------------------------------- crash recovery (#741)

    @Test
    public void aFileWithUnsavedRecoveryIsRefusedBeforeAnyOpen() throws Exception {
        Fixture f = new Fixture();
        DomainFile df = f.file("/fw/a").getDomainFile();
        when(df.canRecover()).thenReturn(true);

        assertThrows(UnsavedRecoveryException.class, () -> f.getProgram("/fw/a"));
        assertThrows(UnsavedRecoveryException.class, () -> f.getProgram("a"));

        verify(df, never()).getDomainObject(any(), anyBoolean(), anyBoolean(), any());
        verify(df, never()).getImmutableDomainObject(any(), anyInt(), any());
    }

    @Test
    public void aFailedRecoveryIsReportedNotOpenedReadOnly() throws Exception {
        Fixture f = new Fixture();
        DomainFile df = f.file("/fw/a").getDomainFile();
        when(df.canRecover()).thenReturn(true);
        when(df.getDomainObject(any(), anyBoolean(), eq(true), any()))
            .thenThrow(new java.io.IOException("bad snapshot"));

        java.io.IOException e = assertThrows(java.io.IOException.class,
            () -> f.openDomainFile(df, true));

        assertEquals("bad snapshot", e.getMessage());
        verify(df, never()).getImmutableDomainObject(any(), anyInt(), any());
    }
}
