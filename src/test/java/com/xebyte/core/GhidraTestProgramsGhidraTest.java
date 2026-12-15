package com.xebyte.core;

import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * Disposing a test builder must close its program, or the program stays in
 * {@code AutoAnalysisManager}'s static map for the rest of the run (see {@link GhidraTestPrograms}).
 */
public class GhidraTestProgramsGhidraTest {

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
            installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                configuration);
        }
    }

    @Test
    public void disposingAHelperBuilderClosesTheProgramAndDropsItsAnalysisManager() throws Exception {
        ProgramBuilder builder = GhidraTestPrograms.builder("disposal", ProgramBuilder._X64, "gcc");
        ProgramDB program = builder.getProgram();
        AutoAnalysisManager.getAnalysisManager(program);
        assertTrue(AutoAnalysisManager.hasAutoAnalysisManager(program));

        builder.dispose();

        assertTrue("the program is still open after dispose()", program.isClosed());
        assertFalse("the analysis manager outlived its program",
            AutoAnalysisManager.hasAutoAnalysisManager(program));
    }

    /** Why the helper exists: Ghidra's dispose() leaves a program open when someone else is its consumer. */
    @Test
    public void disposeDoesNotReleaseAProgramWhoseConsumerIsSomeoneElse() throws Exception {
        Object consumer = new Object();
        ProgramBuilder builder = new ProgramBuilder("foreign-consumer", ProgramBuilder._X64, "gcc", consumer);
        ProgramDB program = builder.getProgram();
        try {
            builder.dispose();
            assertFalse("Ghidra's dispose() now releases a foreign consumer; "
                + "GhidraTestPrograms may no longer be needed", program.isClosed());
        } finally {
            program.release(consumer);
        }
        assertTrue(program.isClosed());
    }
}
