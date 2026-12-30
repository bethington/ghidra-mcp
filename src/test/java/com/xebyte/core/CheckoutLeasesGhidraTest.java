package com.xebyte.core;

import com.xebyte.headless.CheckoutLeases;
import com.xebyte.headless.HeadlessLeaseOps;
import com.xebyte.headless.HeadlessManagementService;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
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
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * Settling a lease against Ghidra's own version control. A local project versions its files
 * too, so checkout, check-in and undo here are the real ones; only the server is missing.
 */
public class CheckoutLeasesGhidraTest {

    private static final String PATH = "/leased.bin";
    private static final long IDLE = 60_000;

    private final List<String> logged = new ArrayList<>();
    private Path tmp;
    private HeadlessProgramProvider provider;
    private ProjectVersionControl versionControl;
    private HeadlessLeaseOps ops;
    private CheckoutLeases leases;
    private Consumer<Program> afterUnlock;  // a writer that runs once release lets go of the lock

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
    public void createVersionedFile() throws Exception {
        tmp = Files.createTempDirectory("checkout-leases");
        provider = new HeadlessProgramProvider() {
            @Override
            public Program[] getAllOpenPrograms() {
                Program[] open = super.getAllOpenPrograms();
                for (int i = 0; afterUnlock != null && i < open.length; i++) {
                    open[i] = writtenAfterUnlock(open[i]);
                }
                return open;
            }
        };
        Response created = new HeadlessManagementService(provider, null)
            .createProject(tmp.toString(), "Leases");
        assertTrue(created.toJson(), created instanceof Response.Ok);
        ProgramBuilder builder = GhidraTestPrograms.builder("leased.bin", ProgramBuilder._X64);
        try {
            builder.createMemory(".text", "0x1000", 0x100);
            provider.getProject().getProjectData().getRootFolder()
                .createFile("leased.bin", builder.getProgram(), TaskMonitor.DUMMY);
        } finally {
            builder.dispose();
        }
        file().addToVersionControl("first", false, TaskMonitor.DUMMY);
        assertEquals(1, file().getLatestVersion());

        versionControl = new ProjectVersionControl(provider);
        ops = new HeadlessLeaseOps(provider, versionControl);
        leases = new CheckoutLeases(ops, IDLE / 1000, logged::add);
        provider.useLeases(leases);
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
    public void aRolledBackTransactionReleasesTheCheckout() throws Exception {
        Program program = open();
        long before = program.getModificationNumber();
        edit(program, "dry run", false);
        assertTrue("the rollback must look like an edit", program.getModificationNumber() != before);
        assertFalse(program.isChanged());

        settle();

        assertSettled(1);
    }

    @Test
    public void anUnsavedEditIsCheckedIn() throws Exception {
        edit(open(), "kept", true);
        settle();
        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    @Test
    public void aSavedEditFollowedByARollbackIsCheckedIn() throws Exception {
        Program program = open();
        edit(program, "kept", true);
        program.save("saved", TaskMonitor.DUMMY);
        edit(program, "dry run", false);
        assertFalse(program.isChanged());

        settle();

        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    @Test
    public void anUnsavedEditFollowedByARollbackIsCheckedIn() throws Exception {
        Program program = open();
        edit(program, "kept", true);
        edit(program, "dry run", false);
        settle();
        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    /** The edit is on the server already, so what is left is a checkout with nothing in it. */
    @Test
    public void workCheckedInByHandLeavesACheckoutToRelease() throws Exception {
        edit(open(), "kept", true);
        leases.sweep(System.currentTimeMillis());
        Response checkedIn = versionControl.checkin(PATH, "by hand", true, false);
        assertTrue(checkedIn.toJson(), checkedIn instanceof Response.Ok);
        assertTrue(file().isCheckedOut());

        settle();

        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    /** A script's transaction is not under the server's lock, so only the program can refuse. */
    @Test
    public void anOpenTransactionIsNeverReleasedFromUnderItsWriter() throws Exception {
        Program program = open();
        long untouched = program.getModificationNumber();
        int tx = program.startTransaction("script");

        assertFalse(ops.release(PATH, untouched));
        assertFalse(ops.release(PATH, CheckoutLeases.NOT_OPEN));

        program.getListing().setComment(start(program), CommentType.EOL, "kept");
        program.endTransaction(tx, true);
        assertFalse("edited since the decision", ops.release(PATH, untouched));
        assertFalse(ops.release(PATH, CheckoutLeases.NOT_OPEN));
        assertFalse(program.isClosed());
        settle();
        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    @Test
    public void aSavedEditIsNeverReleased() throws Exception {
        Program program = open();
        edit(program, "kept", true);
        program.save("saved", TaskMonitor.DUMMY);
        assertFalse(ops.release(PATH, program.getModificationNumber()));
        assertTrue("closing it would strand the edit", file().isCheckedOut());
        provider.closeProgramByPath(PATH);
        assertFalse(ops.release(PATH, CheckoutLeases.NOT_OPEN));
        assertTrue(file().isCheckedOut());
    }

    /** Ghidra cannot close a locked program, so a writer can slip in just before the close. */
    @Test
    public void anEditCommittedBeforeTheCloseIsKept() throws Exception {
        Program program = open();
        long untouched = program.getModificationNumber();
        afterUnlock = p -> edit(p, "kept", true);
        assertFalse(ops.release(PATH, untouched));
        afterUnlock = null;
        settle();
        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    /** Unsaved changes at the untouched number are what an upgrade on open looks like. */
    @Test
    public void anEditCommittedBeforeTheCloseOfAnUpgradedProgramIsKept() throws Exception {
        Program program = open();
        edit(program, "upgrade", true);
        long untouched = program.getModificationNumber();
        afterUnlock = p -> edit(p, "kept", true);
        assertFalse(ops.release(PATH, untouched));
        afterUnlock = null;
        settle();
        assertSettled(2);
        assertEquals("kept", comment(open()));
    }

    @Test
    public void aTransactionOpenedBeforeTheCloseStopsTheRelease() throws Exception {
        for (boolean upgraded : new boolean[] {false, true}) {
            for (boolean editsFirst : new boolean[] {false, true}) {
                String at = "upgraded=" + upgraded + " editsFirst=" + editsFirst;
                Program program = open();
                if (upgraded) {
                    edit(program, "upgrade", true);
                }
                int version = file().getLatestVersion();
                int[] tx = new int[1];
                afterUnlock = p -> {
                    tx[0] = p.startTransaction("script");
                    if (editsFirst) {
                        p.getListing().setComment(start(p), CommentType.EOL, "early");
                    }
                };
                assertFalse(at, ops.release(PATH, program.getModificationNumber()));
                afterUnlock = null;
                assertFalse(at + ": closed under its writer", program.isClosed());
                program.getListing().setComment(start(program), CommentType.EOL, at);
                program.endTransaction(tx[0], true);

                settle();

                assertSettled(version + 1);
                assertEquals(at, comment(open()));
                settle();
            }
        }
    }

    @Test
    public void anUpgradeAloneIsReleased() throws Exception {
        Program program = open();
        edit(program, "upgrade", true);
        assertTrue(ops.release(PATH, program.getModificationNumber()));
        assertFalse(file().isCheckedOut());
        assertEquals(1, file().getLatestVersion());
    }

    @Test
    public void anUntouchedProgramIsReleased() throws Exception {
        open();
        settle();
        assertSettled(1);
    }

    private Program open() throws Exception {
        Program program = provider.openDomainFile(file());
        assertTrue("opening takes the checkout", file().isCheckedOut());
        return program;
    }

    /** One sweep to notice what happened, and one after the idle period to act on it. */
    private void settle() {
        long now = System.currentTimeMillis();
        leases.sweep(now);
        leases.sweep(now + 2 * IDLE);
    }

    private void assertSettled(int version) throws Exception {
        assertFalse("still checked out: " + logged, file().isCheckedOut());
        assertEquals(version, file().getLatestVersion());
        assertTrue(logged.toString(), leases.leasedPaths().isEmpty());
    }

    private Program writtenAfterUnlock(Program program) {
        return (Program) Proxy.newProxyInstance(getClass().getClassLoader(),
            new Class<?>[] {Program.class}, (proxy, method, args) -> {
                Object result;
                try {
                    result = method.invoke(program, args);
                } catch (InvocationTargetException e) {
                    throw e.getCause();
                }
                if (method.getName().equals("unlock")) {
                    afterUnlock.accept(program);
                }
                return result;
            });
    }

    private DomainFile file() {
        return provider.findDomainFile(PATH);
    }

    private static Address start(Program program) {
        return program.getMemory().getMinAddress();
    }

    private static void edit(Program program, String text, boolean commit) {
        int tx = program.startTransaction("comment");
        program.getListing().setComment(start(program), CommentType.EOL, text);
        program.endTransaction(tx, commit);
    }

    private static String comment(Program program) {
        return program.getListing().getComment(CommentType.EOL, start(program));
    }
}
