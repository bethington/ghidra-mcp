package com.xebyte.core;

import com.xebyte.headless.HeadlessManagementService;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.data.DomainFileProxy;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Opening many programs must not discard edits to an idle one. Drives real project files: the
 * unsavable program is the same in-memory copy Ghidra opens for a versioned file that is not
 * checked out, and its save fails the same way.
 */
public class CacheEvictionGhidraTest {

    private static final int FILES = ProjectProgramProvider.MAX_CACHED_PROGRAMS + 2;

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
    public void createProject() throws Exception {
        tmp = Files.createTempDirectory("cache-eviction");
        provider = new HeadlessProgramProvider();
        Response created = new HeadlessManagementService(provider, null)
            .createProject(tmp.toString(), "Eviction");
        assertTrue(created.toJson(), created instanceof Response.Ok);
        for (int i = 0; i < FILES; i++) {
            ProgramBuilder builder = GhidraTestPrograms.builder("p" + i, ProgramBuilder._X64);
            try {
                builder.createMemory(".text", "0x1000", 0x100);
                provider.getProject().getProjectData().getRootFolder()
                    .createFile("p" + i, builder.getProgram(), TaskMonitor.DUMMY);
            } finally {
                builder.dispose();
            }
        }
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

    @Test
    public void anEditedInMemoryCopySurvivesASweepAndCanStillBeDiscarded() throws Exception {
        DomainFile file = provider.findDomainFile("/p0");
        Program copy = (Program) file.getReadOnlyDomainObject(provider,
            DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        assertTrue(copy.getDomainFile() instanceof DomainFileProxy);
        provider.trackOpenProgram(copy);
        comment(copy, "someone's edit");

        openAllButTheFirst();

        assertFalse("the edited copy was evicted", copy.isClosed());
        assertSame(copy, provider.getProgram("/p0"));
        assertEquals("someone's edit", comment(copy));
        assertEquals(ProjectProgramProvider.MAX_CACHED_PROGRAMS, provider.getAllOpenPrograms().length);

        assertTrue(provider.closeProgram(copy, false));
        assertTrue(copy.isClosed());
    }

    @Test
    public void anEditedWritableProgramIsSavedAndEvicted() throws Exception {
        Program program = provider.getProgram("/p0");
        comment(program, "saved on the way out");

        openAllButTheFirst();

        assertTrue("an idle program that can be saved still makes room", program.isClosed());
        assertEquals("saved on the way out", comment(provider.getProgram("/p0")));
    }

    /** Reopening the project that is already open closes it first, like opening any other. */
    @Test
    public void reopeningTheProjectRefusesOverAnEditedInMemoryCopy() throws Exception {
        Program copy = (Program) provider.findDomainFile("/p0").getReadOnlyDomainObject(provider,
            DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        provider.trackOpenProgram(copy);
        comment(copy, "someone's edit");
        HeadlessManagementService service = new HeadlessManagementService(provider, null);
        String path = tmp.resolve("Eviction.gpr").toString();

        Response refused = service.openProject(path);

        assertTrue(refused.toJson(), refused instanceof Response.Err);
        assertTrue(refused.toJson(), refused.toJson().contains("/p0"));
        assertEquals("someone's edit", comment(copy));

        provider.closeProgram(copy, false);
        Response opened = service.openProject(path);
        assertTrue(opened.toJson(), opened instanceof Response.Ok);
    }

    private void openAllButTheFirst() {
        for (int i = 1; i < FILES; i++) {
            assertNotNull(provider.getProgram("/p" + i));
        }
    }

    private static Address start(Program program) {
        return program.getMemory().getMinAddress();
    }

    private static void comment(Program program, String text) {
        int tx = program.startTransaction("comment");
        try {
            program.getListing().setComment(start(program), CommentType.EOL, text);
        } finally {
            program.endTransaction(tx, true);
        }
        assertTrue(program.isChanged());
    }

    private static String comment(Program program) {
        return program.getListing().getComment(CommentType.EOL, start(program));
    }
}
