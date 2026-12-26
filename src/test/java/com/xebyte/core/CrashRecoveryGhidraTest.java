package com.xebyte.core;

import com.xebyte.headless.HeadlessManagementService;
import com.xebyte.headless.HeadlessProgramProvider;
import com.xebyte.offline.NoopThreadingStrategy;
import db.DBChangeSet;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * #741: opening a program after a crash must not delete the recovery snapshot holding its
 * unsaved edits.
 *
 * <p>Drives real project files. The "crash" is a copy of the project directory taken while
 * the program is open with an unsaved edit and a snapshot on disk: exactly the bytes a killed
 * Ghidra leaves behind.
 */
public class CrashRecoveryGhidraTest {

    private static final String PATH = "/crash.bin";

    private Path tmp;
    private HeadlessProgramProvider provider;

    @BeforeClass
    public static void initializeGhidra() {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
            installDir != null && !installDir.isBlank());
        assumeTrue("a configured GHIDRA_MCP_FILE_ROOT would deny the temp directory",
            SecurityConfig.getInstance().getFileRoot() == null);
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            try {
                Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                    configuration);
            } catch (Exception e) {
                throw new AssertionError("Ghidra failed to initialize from " + installDir, e);
            }
        }
        ghidra.framework.protocol.ghidra.Handler.registerHandler();
    }

    @Before
    public void crashWithAnUnsavedEdit() throws Exception {
        tmp = Files.createTempDirectory("crash-recovery");
        Path before = Files.createDirectory(tmp.resolve("before"));
        Path after = Files.createDirectory(tmp.resolve("after"));

        HeadlessProgramProvider crashing = new HeadlessProgramProvider();
        try {
            Response created = new HeadlessManagementService(crashing, null)
                .createProject(before.toString(), "Crash");
            assertTrue(created.toJson(), created instanceof Response.Ok);

            ProgramBuilder builder = GhidraTestPrograms.builder("crash.bin", ProgramBuilder._X64);
            try {
                builder.createMemory(".text", "0x1000", 0x100);
                crashing.getProject().getProjectData().getRootFolder()
                    .createFile("crash.bin", builder.getProgram(), TaskMonitor.DUMMY);
            } finally {
                builder.dispose();
            }

            DomainFile file = crashing.findDomainFile(PATH);
            Program program = crashing.openDomainFile(file);
            comment(program, "unsaved edit");
            // DomainFile.takeRecoverySnapshot() does nothing in headless mode (only the GUI
            // autosaves), so take it the way that method does once it holds the lock.
            assertTrue("no snapshot was taken", ((ProgramDB) program).getDBHandle()
                .takeRecoverySnapshot((DBChangeSet) program.getChanges(), TaskMonitor.DUMMY));
            copy(before, after);
            assertFalse("a file that is open has nothing to recover", file.canRecover());
        } finally {
            crashing.closeProject();
        }

        provider = new HeadlessProgramProvider();
        assertTrue(provider.openProject(after.resolve("Crash.gpr").toString()));
        assertTrue("the simulated crash left nothing to recover", file().canRecover());
    }

    @After
    public void tearDown() throws Exception {
        if (provider != null) {
            provider.closeProject();
        }
        if (tmp != null) {
            try (Stream<Path> walk = Files.walk(tmp)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    // ---------------------------------------------------------------- refusing

    @Test
    public void openProgramRefusesAndKeepsTheRecoveryFiles() throws Exception {
        List<String> snapshots = snapshots();
        assertFalse(snapshots.isEmpty());

        String message = err(open(Map.of("path", PATH)));

        assertTrue(message, message.contains(PATH));
        assertTrue(message, message.contains("recover_unsaved=true"));
        assertTrue("still recoverable after the refusal", file().canRecover());
        assertEquals(snapshots, snapshots());
        assertEquals("nothing may be left open", 0, provider.getAllOpenPrograms().length);
    }

    @Test
    public void openingOnDemandRefusesWithTheSameReason() throws Exception {
        for (String name : List.of(PATH, "crash.bin")) {
            ServiceUtils.ProgramOrError result = ServiceUtils.getProgramOrError(provider, name);
            assertTrue(name + " opened", result.hasError());
            String message = err(result.error());
            assertFalse(message, message.contains("Program not found"));
            assertTrue(message, message.contains("recover_unsaved=true"));
        }
        assertTrue(file().canRecover());
    }

    @Test
    public void aLinkToTheProgramIsRefusedToo() throws Exception {
        DomainFile link = file().copyToAsLink(
            provider.getProject().getProjectData().getRootFolder().createFolder("links"), false);

        String message = err(open(Map.of("path", link.getPathname())));

        assertTrue(message, message.contains("recover_unsaved=true"));
        assertTrue(file().canRecover());
    }

    // -------------------------------------------------------------- recovering

    @Test
    public void recoverUnsavedRestoresTheEditWithoutSavingIt() throws Exception {
        Map<String, Object> body = ok(open(Map.of("path", PATH, "recover_unsaved", true)));

        assertEquals(true, body.get("recovered"));
        Program program = provider.getProgram(PATH);
        assertEquals("unsaved edit", comment(program));
        assertTrue("the restored edit is the caller's to save or discard", program.isChanged());
    }

    @Test
    public void aRecoveredEditCanBeDiscarded() throws Exception {
        ok(open(Map.of("path", PATH, "recover_unsaved", true)));

        ok(endpoint("/close_program", Map.of("name", PATH, "save", false)));

        assertFalse(file().canRecover());
        Map<String, Object> body = ok(open(Map.of("path", PATH)));
        assertFalse(body.containsKey("recovered"));
        assertNull(comment(provider.getProgram(PATH)));
    }

    @Test
    public void aRecoveredEditCanBeSaved() throws Exception {
        ok(open(Map.of("path", PATH, "recover_unsaved", true)));

        ok(endpoint("/close_program", Map.of("name", PATH, "save", true)));

        assertFalse(file().canRecover());
        ok(open(Map.of("path", PATH)));
        assertEquals("unsaved edit", comment(provider.getProgram(PATH)));
    }

    @Test
    public void recoverUnsavedWithNothingToRecoverJustOpens() throws Exception {
        ok(open(Map.of("path", PATH, "recover_unsaved", true)));
        ok(endpoint("/close_program", Map.of("name", PATH, "save", true)));

        Map<String, Object> body = ok(open(Map.of("path", PATH, "recover_unsaved", true)));

        assertFalse(body.containsKey("recovered"));
    }

    // ----------------------------------------------------------------- helpers

    private DomainFile file() {
        return provider.getProject().getProjectData().getFile(PATH);
    }

    private Response open(Map<String, Object> body) throws Exception {
        return endpoint("/open_program", body);
    }

    private Response endpoint(String path, Map<String, Object> body) throws Exception {
        NoopThreadingStrategy threading = new NoopThreadingStrategy();
        return new AnnotationScanner(provider, threading, new ProgramScriptService(provider, threading))
            .getEndpoints().stream().filter(e -> e.path().equals(path)).findFirst().orElseThrow()
            .handler().handle(Map.of(), new HashMap<>(body));
    }

    /** The recovery snapshot files on disk, by path. */
    private List<String> snapshots() throws IOException {
        try (Stream<Path> walk = Files.walk(tmp.resolve("after"))) {
            return walk.map(Path::toString).filter(p -> p.endsWith(".grf")).sorted().toList();
        }
    }

    private static void comment(Program program, String text) {
        int tx = program.startTransaction("edit");
        try {
            program.getListing().setComment(program.getMinAddress(),
                ghidra.program.model.listing.CommentType.PLATE, text);
        } finally {
            program.endTransaction(tx, true);
        }
    }

    private static String comment(Program program) {
        return program.getListing().getComment(
            ghidra.program.model.listing.CommentType.PLATE, program.getMinAddress());
    }

    /** Everything but the lock files, which a crash leaves stale and a copy must not carry. */
    private static void copy(Path from, Path to) throws IOException {
        try (Stream<Path> walk = Files.walk(from)) {
            for (Path source : (Iterable<Path>) walk::iterator) {
                String name = source.getFileName().toString();
                if (source.equals(from) || name.endsWith(".lock") || name.endsWith(".lock~")) {
                    continue;
                }
                Files.copy(source, to.resolve(from.relativize(source)));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> ok(Response r) {
        assertTrue("expected success, got " + r.toJson(), r instanceof Response.Ok);
        Map<String, Object> body = (Map<String, Object>) ((Response.Ok) r).data();
        assertNotEquals("expected success, got " + r.toJson(), false, body.get("success"));
        return body;
    }

    private static String err(Response r) {
        assertTrue("expected an error, got " + r.toJson(), r instanceof Response.Err);
        return ((Response.Err) r).message();
    }
}
