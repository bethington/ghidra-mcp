package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * {@code disassemble_bytes} must not hand its instructions to auto-analysis (#685).
 *
 * <p>Ghidra's {@code DisassembleCommand} submits every instruction it lays down to the
 * program's {@link AutoAnalysisManager} unless {@code enableCodeAnalysis(false)} is called,
 * and for a contiguous range it can start that analysis on the calling thread. Inside a
 * dry run that meant: the rollback removed the instructions, the queued "Function" and
 * "Purge" tasks ran anyway on the analysis thread, and their transactions made the next
 * dry run refuse with "another transaction is open". The tool's own comment said
 * "Prevent auto-analysis cascade" while doing nothing of the kind.
 *
 * <p>The observable is {@link AutoAnalysisManager#hasAutoAnalysisManager}: the command only
 * fetches (and so creates) the program's manager when analysis is enabled, so a fresh
 * {@code ProgramBuilder} program still has none afterwards exactly when nothing was
 * submitted. Measured: this assertion fails on the unfixed code.
 */
public class DisassembleBytesNoAnalysisGhidraTest {

    private ProgramBuilder builder;
    private ProgramDB program;
    private FunctionService service;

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

    @Before
    public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("disassemble-no-analysis", ProgramBuilder._X86);
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x100);
        // PUSH EBP; MOV EBP,ESP; POP EBP; RET
        builder.setBytes("0x1000", "55 89 e5 5d c3");
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.trackOpenProgram(program);
        service = new FunctionService(provider, new DirectThreadingStrategy());
        assertFalse("precondition: a fresh program has no analysis manager",
            AutoAnalysisManager.hasAutoAnalysisManager(program));
    }

    @After
    public void tearDown() {
        if (builder != null) {
            builder.dispose();
        }
    }

    private Address addr(String offset) {
        return program.getAddressFactory().getAddress(offset);
    }

    @Test
    public void realDisassemblyLaysDownCodeWithoutSubmittingItToAnalysis() {
        Response response = service.disassembleBytes(addr("0x1000"), null, 5, false, true, 1000, program);

        assertTrue(response.toJson(), response instanceof Response.Ok);
        assertNotNull("the instructions were not laid down",
            program.getListing().getInstructionAt(addr("0x1004")));
        assertFalse("disassemble_bytes submitted its instructions to auto-analysis",
            AutoAnalysisManager.hasAutoAnalysisManager(program));
    }

    private EndpointDef endpoint(String path) {
        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getCurrentProgram()).thenReturn(program);
        when(provider.getProgram(program.getName())).thenReturn(program);
        AnnotationScanner scanner = new AnnotationScanner(provider, new DirectThreadingStrategy(),
            new Object[]{service});
        return scanner.getEndpoints().stream()
            .filter(ep -> ep.path().equals(path)).findFirst().orElseThrow();
    }

    @Test
    public void createFunctionDisassemblesFirstWithoutSubmittingToAnalysis() throws Exception {
        // create_function's disassemble_first built its DisassembleCommand under the fully
        // qualified name, which the first source guard did not recognise, and left analysis on.
        Map<String, Object> body = new HashMap<>();
        body.put("address", "0x1000");
        body.put("disassemble_first", true);
        Response result = endpoint("/create_function").handler()
            .handle(Map.of("program", program.getName()), body);

        assertFalse(result.toJson(), result instanceof Response.Err);
        assertNotNull("no function was created", program.getFunctionManager().getFunctionAt(addr("0x1000")));
        assertFalse("create_function submitted its disassembly to auto-analysis",
            AutoAnalysisManager.hasAutoAnalysisManager(program));
    }

    @Test
    public void dryRunLeavesNoCodeNoAnalysisAndNoOpenTransaction() throws Exception {
        EndpointDef endpoint = endpoint("/disassemble_bytes");
        Map<String, Object> body = new HashMap<>();
        body.put("start_address", "0x1000");
        body.put("length", 5);
        body.put("restrict_to_execute_memory", false);
        body.put("dry_run", true);

        // The issue's exact symptom was the SECOND dry run refusing, so run two.
        for (int attempt = 1; attempt <= 2; attempt++) {
            Response result = endpoint.handler().handle(Map.of("program", program.getName()), body);
            assertFalse("dry run " + attempt + ": " + result.toJson(), result instanceof Response.Err);
            assertTrue(result.toJson(), result.toJson().contains("dry_run"));
            assertNull("dry run " + attempt + " left an open transaction",
                program.getCurrentTransactionInfo());
            assertNull("dry run " + attempt + " was not rolled back",
                program.getListing().getInstructionAt(addr("0x1000")));
        }
        assertFalse("a dry run submitted instructions to auto-analysis",
            AutoAnalysisManager.hasAutoAnalysisManager(program));
    }
}
