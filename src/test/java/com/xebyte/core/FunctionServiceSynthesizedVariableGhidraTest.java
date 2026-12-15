package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;
import org.junit.*;

import java.io.File;
import java.util.*;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Mockito.*;

/** Real decompiler + temporary in-memory program, never a user's saved project. */
public class FunctionServiceSynthesizedVariableGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private Function function;
    private FunctionService service;

    @BeforeClass public static void initializeGhidra() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR required for real Ghidra tests", install != null && !install.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration config = new ApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), config);
        }
        // Plain ApplicationConfiguration does not discover built-ins. Without
        // this, their IDs all alias BAD_DATATYPE_ID and HighFunction's decoded
        // types are bogus even when the native C text is correct.
        ClassSearcher.search(TaskMonitor.DUMMY);
        assertTrue("native fixtures require discovered builtin types",
            ClassSearcher.getClasses(ghidra.program.model.data.BuiltInDataType.class)
                .contains(IntegerDataType.class));
    }

    @Before public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("ssa-type-fixture", ProgramBuilder._X64, "gcc");
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x1100);
        // Save source()'s result, null-check and pass it to consume(), then return it.
        builder.setBytes("0x1000", "53 e8 fa 0f 00 00 48 89 c3 48 85 c0 74 08 48 89 c7 e8 fa 0f 00 00 48 89 d8 5b c3");
        builder.setBytes("0x2000", "c3");
        builder.setBytes("0x2010", "c3");
        builder.disassemble("0x2000", 1);
        builder.disassemble("0x2010", 1);
        builder.createFunction("0x2000");
        builder.createFunction("0x2010");
        builder.disassemble("0x1000", 27);
        function = builder.createFunction("0x1000");
        builder.withTransaction(() -> function.setComment("[RE] Keep this existing plate."));
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.trackOpenProgram(program);
        service = new FunctionService(provider, new DirectThreadingStrategy());
    }

    @After public void tearDown() {
        if (builder != null) builder.dispose();
    }

    private HighFunction high() {
        var result = service.decompileFunctionNoRetry(function, program);
        assertNotNull("real native decompiler returned no result", result);
        assertTrue(result.getErrorMessage(), result.decompileCompleted());
        return result.getHighFunction();
    }

    private String freshC(Function target) {
        var result = service.decompileFunctionNoRetry(target, program);
        assertNotNull("real native decompiler returned no result", result);
        assertTrue(result.getErrorMessage(), result.decompileCompleted());
        return result.getDecompiledFunction().getC();
    }

    private Variable stored(Function target, String name) {
        for (Variable variable : target.getAllVariables()) {
            if (variable.getName().equals(name)) return variable;
        }
        fail("No persisted DB variable named " + name);
        return null;
    }

    private void assertIntPointer(Variable variable) {
        assertTrue(variable.getDataType().toString(), variable.getDataType() instanceof Pointer);
        assertTrue(((Pointer) variable.getDataType()).getDataType().isEquivalent(IntegerDataType.dataType));
    }

    private String synthesizedName() {
        assertEquals("fixture must start with no DB locals", 0, function.getLocalVariables().length);
        var symbols = high().getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            if (!symbol.isParameter() && !symbol.getName().startsWith("unaff_")
                    && !symbol.getName().startsWith("in_") && !symbol.getName().startsWith("extraout_")) {
                return symbol.getName();
            }
        }
        fail("fixture did not recover a synthesized local");
        return null;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> data(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return (Map<String, Object>) ((Response.Ok) response).data();
    }

    @Test public void oneBatchRetypesAndRenamesDecompilerOnlyLocal() {
        String name = synthesizedName();
        String changes = JsonHelper.toJson(Map.of(name, Map.of("name", "pLoadedResult", "type", "int *")));
        Map<String, Object> result = data(service.setVariables(function, changes, program));
        assertEquals(result.toString(), true, result.get("success"));
        assertEquals(1, result.get("types_set"));
        assertEquals(1, result.get("names_set"));
        Variable updated = stored(function, "pLoadedResult");
        assertIntPointer(updated);
        assertTrue(freshC(function).contains("int *pLoadedResult"));
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    @Test public void invalidBatchDoesNotApplyTheValidSubset() {
        String name = synthesizedName();
        Response result = service.setVariables(function, JsonHelper.toJson(Map.of(
            name, Map.of("name", "pLoadedResult", "type", "void *"),
            "missing_local", Map.of("type", "int"))), program);
        assertTrue(result.toJson(), result instanceof Response.Err);
        assertEquals(0, function.getLocalVariables().length);
        assertNull(service.findSymbolByName(high(), "pLoadedResult"));
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    // The guard refuses undefined -> undefined, the no-op it exists for. It must
    // not refuse a defined local being given an undefinedN type: a startsWith
    // check on the requested type did, and took the whole atomic batch with it.
    // An analysed program's data type manager holds the undefinedN types it uses;
    // a fresh ProgramBuilder program does not, so add the one these tests request.
    private void addUndefined8() {
        builder.withTransaction(() -> program.getDataTypeManager().addDataType(Undefined8DataType.dataType, null));
    }

    @Test public void definedLocalCanBeGivenAnUndefinedType() {
        String name = synthesizedName();
        addUndefined8();
        HighSymbol before = service.findSymbolByName(high(), name);
        assertFalse(before.getDataType().getName(), before.getDataType().getName().startsWith("undefined"));
        Map<String, Object> result = data(service.setVariables(function,
            JsonHelper.toJson(Map.of(name, Map.of("type", "undefined8"))), program));
        assertEquals(result.toString(), true, result.get("success"));
        assertEquals(1, result.get("types_set"));
        assertEquals("undefined8", stored(function, name).getDataType().getName());
    }

    @Test public void undefinedToUndefinedIsStillRefused() {
        String name = synthesizedName();
        addUndefined8();
        data(service.setVariables(function,
            JsonHelper.toJson(Map.of(name, Map.of("type", "undefined8"))), program));
        Response again = service.setVariables(function,
            JsonHelper.toJson(Map.of(name, Map.of("type", "undefined8"))), program);
        assertTrue(again.toJson(), again instanceof Response.Err);
        assertTrue(again.toJson(), again.toJson().contains("still undefined"));
    }

    @Test public void successfulSingleRetypeMustMatchFreshDecompiler() {
        String name = synthesizedName();
        Response response = service.setLocalVariableType(function, name, "int *", program);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        Variable updated = stored(function, name);
        assertIntPointer(updated);
        assertTrue(freshC(function).contains("int *" + name));
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    @Test public void singleTypeWriteDoesNotRunAVerificationDecompile() {
        String name = synthesizedName();
        FunctionService checked = spy(service);
        Response response = checked.setLocalVariableType(function, name, "int *", program);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        verify(checked, times(1)).decompileFunction(function, program);
        verify(checked, never()).decompileFunctionNoRetry(function, program);
    }

    @Test public void batchTypeAndRenameUsesOnlyTheOriginalDecompile() {
        String name = synthesizedName();
        FunctionService checked = spy(service);
        String changes = JsonHelper.toJson(Map.of(name, Map.of("name", "pLoadedResult", "type", "int *")));
        Map<String, Object> result = data(checked.setVariables(function, changes, program));
        assertEquals(result.toString(), true, result.get("success"));
        verify(checked, times(1)).decompileFunctionNoRetry(function, program);
    }

    @Test public void establishedApiProducesConcretePointerAfterCommit() throws Exception {
        String name = synthesizedName();
        HighSymbol symbol = service.findSymbolByName(high(), name);
        int transaction = program.startTransaction("Established API test");
        try {
            HighFunctionDBUtil.updateDBVariable(symbol, "pDirectResult",
                new PointerDataType(IntegerDataType.dataType, program.getDataTypeManager()),
                SourceType.USER_DEFINED);
            for (var local : function.getLocalVariables()) {
                System.out.println("DB local: " + local.getName() + ": " + local.getDataType());
            }
        } finally { program.endTransaction(transaction, true); }
        var result = service.decompileFunctionNoRetry(function, program);
        String c = result.getDecompiledFunction().getC();
        System.out.println(c);
        assertTrue(c.contains("int *pDirectResult"));
        assertIntPointer(stored(function, "pDirectResult"));
    }

    @Test public void failedPersistedReadbackRollsBackBatchTypeWrite() {
        String name = synthesizedName();
        FunctionService checked = spy(service);
        doReturn("Forced persisted readback failure").when(checked)
            .verifyPersistedVariableUpdate(any(HighSymbol.class), anyString(), any(DataType.class));
        Response result = checked.setVariables(function, JsonHelper.toJson(Map.of(
            name, Map.of("type", "int *"))), program);
        assertTrue(result.toJson(), result instanceof Response.Err);
        assertEquals(0, function.getLocalVariables().length);
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    @Test public void failedPersistedReadbackRollsBackSingleTypeWrite() {
        String name = synthesizedName();
        FunctionService checked = spy(service);
        doReturn("Forced persisted readback failure").when(checked)
            .verifyPersistedVariableUpdate(any(HighSymbol.class), anyString(), any(DataType.class));
        Response result = checked.setLocalVariableType(function, name, "int *", program);
        assertTrue(result.toJson(), result instanceof Response.Err);
        assertTrue(result.toJson(), result.toJson().contains("Forced persisted readback failure"));
        assertEquals(0, function.getLocalVariables().length);
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    @Test public void ambientOwnerRetainsWorkAndReceivesTruthfulPartialFailure() {
        String name = synthesizedName();
        FunctionService checked = spy(service);
        doReturn("Forced persisted readback failure").when(checked)
            .verifyPersistedVariableUpdate(any(HighSymbol.class), anyString(), any(DataType.class));
        int outer = program.startTransaction("Unrelated outer work");
        try {
            function.setComment("[RE] Outer owner's existing work.");
            Response result = checked.setVariables(function, JsonHelper.toJson(Map.of(
                name, Map.of("type", "int *"))), program);
            assertTrue(result.toJson(), result instanceof Response.Err);
            assertTrue(result.toJson(), result.toJson().contains("surrounding transaction"));
            assertEquals(1, function.getLocalVariables().length);
        } finally { program.endTransaction(outer, true); }
        assertEquals("[RE] Outer owner's existing work.", function.getComment());
    }

    @Test public void opaquePointerReadbackIsStillPointerStorage() {
        String name = synthesizedName();
        Response response = service.setLocalVariableType(function, name, "void *", program);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        Variable updated = stored(function, name);
        assertTrue(updated.getDataType().toString(), updated.getDataType() instanceof Pointer);
        System.out.println("Opaque pointer fresh readback: " + freshC(function));
    }
    @Test public void renameOnlyDoesNotRequireAnExplicitType() {
        String name = synthesizedName();
        Map<String, Object> result = data(service.setVariables(function,
            JsonHelper.toJson(Map.of(name, Map.of("name", "loadedResult"))), program));
        assertEquals(true, result.get("success"));
        assertEquals(0, result.get("types_set"));
        assertEquals(1, result.get("names_set"));
        assertNotNull(stored(function, "loadedResult"));
        // An undefined register local can be omitted from fresh SSA output. Do
        // not pin its inferred type just to make that rendering deterministic.
        assertEquals("[RE] Keep this existing plate.", function.getComment());
    }

    @Test public void inferredParameterCanBeTypedAndNamedInOneBatch() throws Exception {
        builder.setBytes("0x1100", "48 8b 07 48 85 c0 74 03 48 8b 00 c3");
        builder.disassemble("0x1100", 12);
        Function target = builder.createFunction("0x1100");
        var before = service.decompileFunctionNoRetry(target, program).getHighFunction();
        HighSymbol parameter = before.getLocalSymbolMap().getParamSymbol(0);
        assertNotNull("fixture needs a recovered RDI parameter", parameter);
        Map<String, Object> result = data(service.setVariables(target,
            JsonHelper.toJson(Map.of(parameter.getName(), Map.of("name", "pInput", "type", "int *"))), program));
        assertEquals(true, result.get("success"));
        assertTrue(freshC(target).contains("int *pInput"));
        var stored = stored(target, "pInput");
        assertTrue(stored instanceof ghidra.program.model.listing.Parameter);
        assertIntPointer(stored);
        assertEquals(SourceType.USER_DEFINED, stored.getSource());
    }
}
