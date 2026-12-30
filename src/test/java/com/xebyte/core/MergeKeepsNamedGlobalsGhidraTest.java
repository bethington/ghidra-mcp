package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined4DataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

import static org.junit.Assert.*;

/**
 * {@code merge_program_documentation} must not delete a named global in the target.
 *
 * <p>It cleared the whole range of each source data item before typing it, with no check, so
 * an array in the source removed the type and data of any global the target had inside that
 * range. The response counted it as applied. The other writers refuse the same write; a bulk
 * merge skips the item and says so, and a dry run gives the same answer.
 */
public class MergeKeepsNamedGlobalsGhidraTest {
    private static final long BASE = 0x403100;
    private static final DataType INT = IntegerDataType.dataType;

    private ProgramBuilder sourceBuilder;
    private ProgramBuilder targetBuilder;
    private ProgramDB source;
    private ProgramDB target;

    @BeforeClass public static void initializeGhidra() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        org.junit.Assume.assumeTrue(install != null && !install.isBlank());
        if (!ghidra.framework.Application.isInitialized()) {
            var config = new ghidra.framework.ApplicationConfiguration();
            config.setInitializeLogging(false);
            ghidra.framework.Application.initializeApplication(
                    new ghidra.GhidraApplicationLayout(new java.io.File(install)), config);
        }
    }

    @Before public void setUp() throws Exception {
        sourceBuilder = GhidraTestPrograms.builder("merge-source", ProgramBuilder._X86, "windows");
        targetBuilder = GhidraTestPrograms.builder("merge-target", ProgramBuilder._X86, "windows");
        source = sourceBuilder.getProgram();
        target = targetBuilder.getProgram();
        for (ProgramBuilder b : List.of(sourceBuilder, targetBuilder)) b.createMemory(".rdata", "0x403000", 0x1000);
    }

    @After public void tearDown() {
        if (sourceBuilder != null) sourceBuilder.dispose();
        if (targetBuilder != null) targetBuilder.dispose();
    }

    private static Address addr(ProgramDB program, long value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    /** Type {@code address}, and name it unless {@code name} is null. A null type only names it. */
    private static void global(ProgramDB program, long address, DataType type, String name) throws Exception {
        int tx = program.startTransaction("fixture");
        try {
            if (type != null) program.getListing().createData(addr(program, address), type);
            if (name != null) {
                program.getSymbolTable().createLabel(addr(program, address), name, SourceType.USER_DEFINED);
            }
        } finally { program.endTransaction(tx, true); }
    }

    private static DataType ints(int count) { return new ArrayDataType(INT, count, 4); }

    @SuppressWarnings("unchecked") private Map<String, Object> merge(boolean dryRun) {
        Response response = new DocumentationHashService(new HeadlessProgramProvider(),
                new DirectThreadingStrategy(), new BinaryComparisonService())
                .mergeProgramDocumentation(source, target, dryRun);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return (Map<String, Object>) ((Response.Ok) response).data();
    }

    private String typeAt(long address) {
        Data data = target.getListing().getDefinedDataAt(addr(target, address));
        return data == null ? null : data.getDataType().getName();
    }

    private static Map<?, ?> skipped(Map<String, Object> result) {
        Map<?, ?> skipped = (Map<?, ?>) result.get("data_definitions_skipped");
        assertNotNull(result.toString(), skipped);
        return skipped;
    }

    private static void assertSkipped(Map<String, Object> result, String reason, String victim) {
        Map<?, ?> skipped = skipped(result);
        assertEquals(skipped.toString(), 1, skipped.get("count"));
        Map<?, ?> item = (Map<?, ?>) ((List<?>) skipped.get("items")).get(0);
        assertEquals(reason, item.get("reason"));
        assertTrue(item.toString(), String.valueOf(item.get("would_destroy")).contains(victim));
        assertEquals(Map.of("planned", 0, "applied", 0), result.get("data_definitions"));
    }

    @Test public void anArrayOverANamedGlobalIsSkippedAndReported() throws Exception {
        global(source, BASE, ints(4), null);
        global(target, BASE + 4, INT, "g_dwPlayerCount");

        assertSkipped(merge(false), "type_would_evict", "g_dwPlayerCount");

        assertEquals("int", typeAt(BASE + 4));
    }

    @Test public void aTypeInsideANamedArrayIsSkippedAndReported() throws Exception {
        global(source, BASE + 4, ByteDataType.dataType, null);
        global(target, BASE, ints(4), "g_adwSlots");

        assertSkipped(merge(false), "type_would_evict", "g_adwSlots");

        assertEquals("int[4]", typeAt(BASE));
    }

    @Test public void aDryRunReportsTheSameSkip() throws Exception {
        global(source, BASE, ints(4), "g_adwSlots");
        global(target, BASE + 4, INT, "g_dwPlayerCount");

        Map<String, Object> preview = merge(true);
        Map<String, Object> applied = merge(false);

        assertSkipped(preview, "type_would_evict", "g_dwPlayerCount");
        assertEquals(preview.get("data_definitions_skipped"), applied.get("data_definitions_skipped"));
        assertEquals(preview.get("data_definitions"), applied.get("data_definitions"));
    }

    /** The merge names DAT_ data before it types anything, so its own labels must not block it. */
    @Test public void aLabelTheMergeItselfCopiesDoesNotBlock() throws Exception {
        global(source, BASE, ints(4), "g_adwSlots");
        global(source, BASE + 4, null, "g_dwSecondSlot");
        global(target, BASE + 4, INT, null);

        Map<String, Object> preview = merge(true);
        Map<String, Object> applied = merge(false);

        assertEquals(0, skipped(applied).get("count"));
        assertEquals("int[4]", typeAt(BASE));
        assertEquals(preview.get("data_definitions"), applied.get("data_definitions"));
    }

    /** Retyping the global at an address is the point of a merge, even into several smaller ones. */
    @Test public void aSourceThatSplitsANamedArrayStillApplies() throws Exception {
        global(source, BASE, INT, "g_dwFirst");
        global(source, BASE + 4, INT, "g_dwSecond");
        global(target, BASE, ints(2), "g_adwPair");

        Map<String, Object> preview = merge(true);
        Map<String, Object> applied = merge(false);

        assertEquals(0, skipped(applied).get("count"));
        assertEquals("int", typeAt(BASE));
        assertEquals("int", typeAt(BASE + 4));
        assertEquals(preview.get("data_definitions"), applied.get("data_definitions"));
    }

    @Test public void aSecondRunHasNothingToDo() throws Exception {
        global(source, BASE, ints(4), "g_adwSlots");
        global(source, BASE + 4, null, "g_dwSecondSlot");
        merge(false);

        Map<String, Object> again = merge(false);

        assertEquals(Map.of("planned", 0, "applied", 0), again.get("data_definitions"));
        assertEquals(0, skipped(again).get("count"));
    }

    private static StructureDataType foo(int fields) {
        StructureDataType type = new StructureDataType("Foo", 0);
        for (int i = 0; i < fields; i++) type.add(INT, "f" + i, null);
        return type;
    }

    /** The merge replaces struct definitions first, so a global can grow over the next item. */
    @Test public void aGlobalWhoseStructGrowsInTheMergeIsKept() throws Exception {
        global(source, BASE + 16, foo(2), "g_other");
        global(source, BASE + 4, INT, null);
        global(target, BASE, foo(1), "g_foo");

        Map<String, Object> preview = merge(true);
        Map<String, Object> applied = merge(false);

        assertEquals("Foo", typeAt(BASE));
        assertTrue(skipped(applied).toString(), skipped(applied).toString().contains("g_foo"));
        assertEquals(skipped(preview), skipped(applied));
    }

    @Test public void aStructThatGrowsDoesNotRemoveTheGlobalAfterIt() throws Exception {
        global(source, BASE + 16, foo(2), "g_other");
        global(target, BASE, foo(1), "g_foo");
        global(target, BASE + 4, INT, "g_dwNext");

        merge(false);

        assertEquals("int", typeAt(BASE + 4));
    }

    @Test public void codeInsideAFunctionIsSkippedAndReported() throws Exception {
        for (ProgramBuilder b : List.of(sourceBuilder, targetBuilder)) b.createMemory(".text", "0x401000", 0x100);
        targetBuilder.setBytes("0x401000", "55 8b ec 83 ec 10 c9 c3");
        targetBuilder.disassemble("0x401000", 8);
        targetBuilder.createFunction("0x401000");
        String before = target.getListing().getInstructionAt(addr(target, 0x401003)).toString();
        global(source, 0x401003, ByteDataType.dataType, null);

        assertSkipped(merge(false), "function_code", "401000");

        assertEquals(before, String.valueOf(target.getListing().getInstructionAt(addr(target, 0x401003))));
    }

    /** A string is as long as the bytes under it, which can differ between the two programs. */
    @Test public void aStringThatRunsLongerInTheTargetIsSkipped() throws Exception {
        sourceBuilder.setBytes("0x403100", "61 62 63 00");
        targetBuilder.setBytes("0x403100", "61 62 63 64 65 66 00");
        global(source, BASE, new StringDataType(), null);
        global(target, BASE, new ArrayDataType(CharDataType.dataType, 4, 1), "g_szName");
        global(target, BASE + 4, ByteDataType.dataType, "g_next");

        Map<String, Object> preview = merge(true);
        Map<String, Object> applied = merge(false);

        assertSkipped(applied, "type_would_evict", "g_next");
        assertEquals("char[4]", typeAt(BASE));
        assertEquals("byte", typeAt(BASE + 4));
        assertEquals(skipped(preview), skipped(applied));
    }

    @Test public void aTypeThatDoesNotFitTheTargetsMemoryClearsNothing() throws Exception {
        sourceBuilder.createMemory(".long", "0x405000", 0x100);
        targetBuilder.createMemory(".short", "0x405000", 0x8);
        global(source, 0x405000, ints(4), null);
        global(target, 0x405000, INT, "g_dwLast");

        Map<String, Object> applied = merge(false);

        assertEquals("int", typeAt(0x405000));
        assertEquals(1, applied.get("errors"));
    }

    @Test public void anUndefinedSourceItemDoesNotReplaceAType() throws Exception {
        global(source, BASE, Undefined4DataType.dataType, null);
        global(target, BASE, foo(3), "g_foo");

        Map<String, Object> applied = merge(false);

        assertEquals("Foo", typeAt(BASE));
        assertEquals(0, skipped(applied).get("count"));
    }

    @Test public void aDryRunChangesNothing() throws Exception {
        global(source, BASE, foo(2), "g_foo");
        global(target, BASE, INT, null);

        Map<String, Object> preview = merge(true);

        assertEquals(Map.of("planned", 1, "applied", 1), preview.get("data_definitions"));
        assertEquals("int", typeAt(BASE));
        assertNull(target.getDataTypeManager().getDataType("/Foo"));
        Symbol symbol = target.getSymbolTable().getPrimarySymbol(addr(target, BASE));
        assertTrue(String.valueOf(symbol), symbol == null || !symbol.getName().equals("g_foo"));
        assertNull("the rollback closed its transaction", target.getCurrentTransactionInfo());
    }

    /**
     * Ghidra has one transaction per program, so an edit made while a preview held one open on
     * the target was rolled back with it, and nothing said so.
     */
    @Test public void anEditMadeDuringADryRunIsKept() throws Exception {
        global(source, BASE, INT, null);
        Address edited = addr(target, BASE + 0x100);
        var strategy = new DirectThreadingStrategy() {
            private void guiEdit() throws InterruptedException {
                Thread gui = new Thread(() -> {
                    int tx = target.startTransaction("GUI edit");
                    target.getListing().setComment(edited, CodeUnit.EOL_COMMENT, "typed by the user");
                    target.endTransaction(tx, true);
                });
                gui.start();
                gui.join();
            }
            @Override public <T> T executeRead(Callable<T> action) throws Exception {
                return super.executeRead(() -> { guiEdit(); return action.call(); });
            }
            @Override public <T> T executeWrite(Program p, String name, Callable<T> action) throws Exception {
                return super.executeWrite(p, name, () -> { guiEdit(); return action.call(); });
            }
        };

        Response response = new DocumentationHashService(new HeadlessProgramProvider(), strategy,
                new BinaryComparisonService()).mergeProgramDocumentation(source, target, true);

        assertTrue(response.toJson(), response instanceof Response.Ok);
        assertEquals("typed by the user", target.getListing().getComment(CodeUnit.EOL_COMMENT, edited));
    }

    /**
     * A rolled-back preview still told auto-analysis what it had changed, and those tasks ran
     * afterwards (#685 is the same fault). It also moved the number headless check-in reads as
     * "this program was edited".
     */
    @Test public void aDryRunLeavesNoTraceOnTheTarget() throws Exception {
        for (ProgramBuilder b : List.of(sourceBuilder, targetBuilder)) {
            b.createMemory(".text", "0x401000", 0x100);
            b.setBytes("0x401000", "55 8b ec c9 c3");
            b.disassemble("0x401000", 5);
            b.createFunction("0x401000");
        }
        int tx = source.startTransaction("fixture");
        try {
            var function = source.getFunctionManager().getFunctionAt(addr(source, 0x401000));
            function.setNoReturn(true);
            function.setReturnType(INT, SourceType.USER_DEFINED);
        } finally { source.endTransaction(tx, true); }
        AutoAnalysisManager analysis = AutoAnalysisManager.getAnalysisManager(target);
        var queue = (ghidra.util.datastruct.PriorityQueue<?>) field(analysis, "queue");
        // Analysis hears of changes on a private queue with its own timer, which flushEvents skips.
        var events = (ghidra.framework.model.EventQueueID) field(analysis, "eventQueueID");
        target.flushPrivateEventQueue(events);
        queue.clear();   // what building the fixture left
        long before = target.getModificationNumber();

        Map<String, Object> preview = merge(true);
        target.flushPrivateEventQueue(events);

        assertEquals(Map.of("planned", 1, "applied", 1), preview.get("function_signatures"));
        assertEquals("analysis tasks left behind", 0, queue.size());
        assertEquals(before, target.getModificationNumber());
        assertEquals(target.getName(), preview.get("target"));
    }

    private static Object field(Object owner, String name) throws Exception {
        var field = owner.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(owner);
    }

    /** The preview must see edits that are not saved yet, not the last saved version. */
    @Test public void aDryRunSeesUnsavedEdits() throws Exception {
        global(source, BASE, ints(4), null);
        global(target, BASE + 4, INT, "g_dwUnsaved");

        assertTrue("fixture has an edit to undo", target.canUndo());
        assertSkipped(merge(true), "type_would_evict", "g_dwUnsaved");
        assertTrue("undo history survives", target.canUndo());
    }

    /** A rollback inside somebody else's transaction would undo their work too. */
    @Test public void aDryRunRefusesInsideAnotherTransaction() throws Exception {
        int tx = target.startTransaction("GUI edit");
        try {
            target.getListing().createData(addr(target, BASE), INT);
            Response response = new DocumentationHashService(new HeadlessProgramProvider(),
                    new DirectThreadingStrategy(), new BinaryComparisonService())
                    .mergeProgramDocumentation(source, target, true);
            assertTrue(response.toJson(), response instanceof Response.Err);
        } finally { target.endTransaction(tx, true); }
        assertEquals("int", typeAt(BASE));
    }
}
