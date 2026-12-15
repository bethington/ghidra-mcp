package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Function;
import org.junit.*;
import java.io.File;
import java.util.*;
import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

public class OverrideServiceGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private OverrideService service;
    private HeadlessProgramProvider provider;

    @BeforeClass public static void initialize() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue(install != null && !install.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration config = new ApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), config);
        }
    }

    @Before public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("overrides", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x1100);
        builder.setBytes("0x1000", "e8 fb 0f 00 00 c3");
        builder.setBytes("0x2000", "c3");
        builder.setBytes("0x1020", "ff d0 c3");
        builder.disassemble("0x1000", 6);
        builder.disassemble("0x2000", 1);
        builder.disassemble("0x1020", 3);
        builder.createFunction("0x1000");
        builder.createFunction("0x2000");
        builder.createFunction("0x1020");
        provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        provider.trackOpenProgram(program);
        service = new OverrideService(provider, new DirectThreadingStrategy());
    }

    @After public void tearDown() { builder.dispose(); }

    private static void ok(Response response) { assertTrue(response.toJson(), response instanceof Response.Ok); }

    @Test public void stackOverridesIncludeZeroAndNegativeAndRemoveStale() throws Exception {
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("\"has_override\":false"));
        ok(service.setStackDepthChange("0x1000", 0, program));
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("\"stack_depth_change\":0"));
        ok(service.setStackDepthChange("0x1000", -8, program));
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("\"stack_depth_change\":-8"));
        builder.withTransaction(() -> program.getListing().clearCodeUnits(builder.addr("0x1000"), builder.addr("0x1004"), false));
        ok(service.removeStackDepthChange("0x1000", program));
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("\"has_override\":false"));
        assertTrue(service.setStackDepthChange("0x1000", 4, program) instanceof Response.Err);
    }

    @Test public void callSiteReplacementIsLocalizedAndRejectsNonCalls() {
        Function caller = program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
        Function callee = program.getFunctionManager().getFunctionAt(builder.addr("0x2000"));
        String beforeCaller = caller.getSignature().getPrototypeString(true);
        String beforeCallee = callee.getSignature().getPrototypeString(true);
        ok(service.setCallSitePrototype("0x1000", "int __cdecl placeholder(char *buf, int n)", program));
        assertTrue(service.getCallSitePrototype("0x1000", program).toJson().contains("char *"));
        ok(service.setCallSitePrototype("0x1000", "void __stdcall other(int count)", program));
        String result = service.getCallSitePrototype("0x1000", program).toJson();
        assertTrue(result, result.contains("count"));
        assertFalse(result, result.contains("buf"));
        assertEquals(beforeCaller, caller.getSignature().getPrototypeString(true));
        assertEquals(beforeCallee, callee.getSignature().getPrototypeString(true));
        assertTrue(service.setCallSitePrototype("0x1005", "void x(void)", program) instanceof Response.Err);
        assertTrue(service.setCallSitePrototype("0x1000", "not a declaration", program) instanceof Response.Err);
        assertEquals(result, service.getCallSitePrototype("0x1000", program).toJson());
    }

    @Test public void conventionsAcceptAliasesAndDefaultWithoutChangingNameOrCustomStorage() throws Exception {
        Function function = program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
        String name = function.getName();
        ok(service.setFunctionCallingConvention("0x1000", "thiscall", program));
        assertEquals("__thiscall", function.getCallingConventionName());
        builder.withTransaction(() -> function.setCustomVariableStorage(true));
        ok(service.setFunctionCallingConvention("0x1000", "cdecl", program));
        assertTrue(function.hasCustomVariableStorage());
        assertEquals(name, function.getName());
        ok(service.setFunctionCallingConvention("0x1000", "default", program));
        assertTrue(service.setFunctionCallingConvention("0x1001", "cdecl", program) instanceof Response.Err);
        assertTrue(service.setFunctionCallingConvention("0x1000", "unsupported", program) instanceof Response.Err);
    }

    @Test public void schemaExposesAllSixToolsWithProgramSelectors() {
        AnnotationScanner scanner = new AnnotationScanner(provider, service);
        assertEquals(6, scanner.getEndpoints().size());
        String schema = scanner.generateSchema();
        assertTrue(schema.contains("set_stack_depth_change"));
        assertTrue(schema.contains("call_address"));
        assertTrue(schema.contains("program"));
    }

    @Test public void stackDeltaBindingRejectsLossyAndMissingValuesWithoutWriting() throws Exception {
        AnnotationScanner scanner = new AnnotationScanner(provider, service);
        EndpointDef endpoint = scanner.getEndpoints().stream()
            .filter(e -> e.path().equals("/set_stack_depth_change")).findFirst().orElseThrow();
        for (Object invalid : List.of(1.5, 2147483648L, -2147483649L, "junk")) {
            Response response = endpoint.handler().handle(Map.of(),
                Map.of("address", "0x1000", "stack_depth_change", invalid));
            assertTrue(response.toJson(), response instanceof Response.Err);
            assertNull(CallDepthChangeInfo.getStackDepthChange(program, builder.addr("0x1000")));
        }
        Response missing = endpoint.handler().handle(Map.of(), Map.of("address", "0x1000"));
        assertTrue(missing.toJson(), missing instanceof Response.Err);
        assertNull(CallDepthChangeInfo.getStackDepthChange(program, builder.addr("0x1000")));
        for (int delta : new int[] {0, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            ok(endpoint.handler().handle(Map.of(), Map.of("address", "0x1000", "stack_depth_change", delta)));
            assertEquals(Integer.valueOf(delta),
                CallDepthChangeInfo.getStackDepthChange(program, builder.addr("0x1000")));
        }
    }

    @Test public void replacingOneCallSiteLeavesAnotherCallToTheSameCalleeUnchanged() throws Exception {
        builder.setBytes("0x1040", "e8 bb 0f 00 00 e8 b6 0f 00 00 c3");
        builder.disassemble("0x1040", 11);
        builder.createFunction("0x1040");
        ok(service.setCallSitePrototype("0x1040", "int first(int n)", program));
        assertTrue(service.getCallSitePrototype("0x1045", program).toJson().contains("\"has_override\":false"));
        ok(service.setCallSitePrototype("0x1045", "void second(char *buf)", program));
        String second = service.getCallSitePrototype("0x1045", program).toJson();
        ok(service.setCallSitePrototype("0x1040", "void replacement(void)", program));
        assertEquals(second, service.getCallSitePrototype("0x1045", program).toJson());
        String first = service.getCallSitePrototype("0x1040", program).toJson();
        assertTrue(service.setCallSitePrototype("0x1040", "not a declaration", program) instanceof Response.Err);
        assertEquals(first, service.getCallSitePrototype("0x1040", program).toJson());
        assertEquals(second, service.getCallSitePrototype("0x1045", program).toJson());
    }

    @Test public void indirectCallVarargsAndSignedStackLimits() {
        ok(service.setCallSitePrototype("0x1020", "int indirect(char *format, ...)", program));
        String result = service.getCallSitePrototype("0x1020", program).toJson();
        assertTrue(result, result.contains("..."));
        ok(service.setStackDepthChange("0x1000", Integer.MIN_VALUE, program));
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("-2147483648"));
        ok(service.setStackDepthChange("0x1000", Integer.MAX_VALUE, program));
        assertTrue(service.getStackDepthChange("0x1000", program).toJson().contains("2147483647"));
    }
}
