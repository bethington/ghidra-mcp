package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;
import org.junit.*;

import java.util.Iterator;

import static org.junit.Assert.*;

/**
 * The fixture calls int f() twice and passes each result to g(int) twice, so the decompiler
 * reuses one name (two merge groups of one variable) for two unrelated values.
 */
public class SplitVariableGhidraTest {
    private static final String FIRST_CALL = "0x1000";
    private static final String SECOND_CALL = "0x1019";

    private ProgramBuilder builder;
    private ProgramDB program;
    private FunctionService service;
    private Function function;

    @BeforeClass public static void initialize() throws Exception {
        OverrideServiceGhidraTest.initialize();
        // Without built-in type discovery every decoded decompiler type aliases BAD_DATATYPE_ID.
        ClassSearcher.search(TaskMonitor.DUMMY);
    }

    @Before public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("split-variable", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x200);
        builder.setBytes("0x1000", "e8 fb 00 00 00 89 c6 56 e8 03 01 00 00 83 c4 04 56 e8 fa 00 00 00 83 c4 04 "
            + "e8 e2 00 00 00 89 c6 56 e8 ea 00 00 00 83 c4 04 56 e8 e1 00 00 00 83 c4 04 c3");
        builder.setBytes("0x1100", "c3");
        builder.setBytes("0x1110", "c3");
        builder.disassemble("0x1000", 51);
        builder.disassemble("0x1100", 1);
        builder.disassemble("0x1110", 1);
        builder.createFunction("0x1100");
        builder.createFunction("0x1110");
        builder.createFunction("0x1000");
        function = program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
        new DirectThreadingStrategy().executeWrite(program, "Set up callees", () -> {
            function.setCallingConvention("__cdecl");
            Function source = program.getFunctionManager().getFunctionAt(builder.addr("0x1100"));
            source.setCallingConvention("__cdecl");
            source.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
            Function sink = program.getFunctionManager().getFunctionAt(builder.addr("0x1110"));
            sink.setCallingConvention("__cdecl");
            sink.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED);
            sink.addParameter(new ParameterImpl("value", IntegerDataType.dataType, program), SourceType.USER_DEFINED);
            return null;
        });
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        provider.trackOpenProgram(program);
        service = new FunctionService(provider, new DirectThreadingStrategy());
    }

    @After public void tearDown() { builder.dispose(); }

    private static void ok(Response response) { assertTrue(response.toJson(), response instanceof Response.Ok); }

    private static String err(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Err);
        return response.toJson();
    }

    private String decompiled() {
        return service.decompileFunction(function, program).getDecompiledFunction().getC();
    }

    /** The one local the decompiler shared between both calls' results. */
    private String sharedName() {
        Iterator<HighSymbol> symbols = service.decompileFunction(function, program).getHighFunction()
            .getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            HighVariable high = symbol.getHighVariable();
            if (high != null && FunctionService.instancesByMergeGroup(high).size() > 1) return symbol.getName();
        }
        fail("fixture did not recover a variable with two merge groups: " + decompiled());
        return null;
    }

    private long storedLocals() { return function.getLocalVariables().length; }

    @Test public void instancesListEachMergeGroupWithItsAddresses() {
        String name = sharedName();
        Response response = service.getVariableInstances(function, name, program);
        ok(response);
        String json = response.toJson();
        assertTrue(json, json.contains("\"splittable\":true"));
        assertTrue(json, json.contains("\"merge_group\":0"));
        assertTrue(json, json.contains("\"merge_group\":1"));
        assertTrue(json, json.contains("\"defined_at\":[\"00001000\"]"));
        assertTrue(json, json.contains("\"defined_at\":[\"00001019\"]"));
        assertTrue(json, json.contains("\"00001021\""));
    }

    @Test public void splittingByAddressGivesTheSecondValueItsOwnVariable() {
        String name = sharedName();
        ok(service.splitVariable(function, name, "secondResult", SECOND_CALL, -1, program));
        String code = decompiled();
        assertTrue(code, code.contains("secondResult = FUN_00001100();"));
        assertTrue(code, code.contains("FUN_00001110(secondResult);"));
        assertFalse(code, code.contains(name + " = FUN_00001100();\n      FUN_00001110(" + name + ");\n      FUN_00001110("
            + name + ");\n      " + name + " = FUN_00001100();"));
        assertEquals(1, storedLocals());
        assertEquals("secondResult", function.getLocalVariables()[0].getName());
        assertEquals(4, function.getLocalVariables()[0].getLength());
        assertTrue(function.getLocalVariables()[0].getDataType().isEquivalent(IntegerDataType.dataType));
    }

    @Test public void splittingByMergeGroupMatchesSplittingByAddress() {
        String name = sharedName();
        ok(service.splitVariable(function, name, "secondResult", "", 1, program));
        assertTrue(decompiled(), decompiled().contains("secondResult = FUN_00001100();"));
    }

    @Test public void anAddressInsideTheInstructionResolvesToIt() {
        ok(service.splitVariable(function, sharedName(), "secondResult", "0x101a", -1, program));
        assertTrue(decompiled(), decompiled().contains("secondResult = FUN_00001100();"));
    }

    @Test public void theFirstGroupCanBeSplitOutToo() {
        String name = sharedName();
        ok(service.splitVariable(function, name, "firstResult", FIRST_CALL, -1, program));
        String code = decompiled();
        assertTrue(code, code.contains("firstResult = FUN_00001100();"));
        assertEquals("firstResult", function.getLocalVariables()[0].getName());
    }

    @Test public void aSplitVariableCannotBeSplitAgain() {
        String name = sharedName();
        ok(service.splitVariable(function, name, "secondResult", SECOND_CALL, -1, program));
        String message = err(service.splitVariable(function, "secondResult", "again", "", 0, program));
        assertTrue(message, message.contains("single merge group") || message.contains("isolated"));
    }

    @Test public void badRequestsChangeNothing() {
        String name = sharedName();
        assertTrue(err(service.splitVariable(function, name, "x", "", -1, program)).contains("instruction_address or merge_group"));
        assertTrue(err(service.splitVariable(function, "missing", "x", SECOND_CALL, -1, program)).contains("not found"));
        assertTrue(err(service.splitVariable(function, name, "x", "0x1005", -1, program)).contains("No instance"));
        assertTrue(err(service.splitVariable(function, name, "x", "", 7, program)).contains("no merge group 7"));
        assertTrue(err(service.splitVariable(function, name, "x", SECOND_CALL, 0, program)).contains("No instance"));
        assertTrue(err(service.splitVariable(function, name, "x", "nonsense", -1, program)).length() > 0);
        assertTrue(err(service.splitVariable(function, name, " ", SECOND_CALL, -1, program)).contains("New name"));
        assertEquals(0, storedLocals());
        assertTrue(decompiled(), decompiled().contains(name + " = FUN_00001100();"));
    }

    @Test public void aNameAlreadyUsedInTheFunctionIsRefused() throws Exception {
        new DirectThreadingStrategy().executeWrite(program, "Add a stored local", () -> {
            function.addLocalVariable(new LocalVariableImpl("taken", IntegerDataType.dataType, -8, program),
                SourceType.USER_DEFINED);
            return null;
        });
        String message = err(service.splitVariable(function, sharedName(), "taken", SECOND_CALL, -1, program));
        assertTrue(message, message.contains("Duplicate name"));
        assertEquals(1, storedLocals());
    }

    @Test public void bothToolsAreAnnotatedForTheSchema() {
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        AnnotationScanner scanner = new AnnotationScanner(provider, service);
        String schema = scanner.generateSchema();
        assertTrue(schema.contains("/split_variable"));
        assertTrue(schema.contains("/get_variable_instances"));
    }
}
