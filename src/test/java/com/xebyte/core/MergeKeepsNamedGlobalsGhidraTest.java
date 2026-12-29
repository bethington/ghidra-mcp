package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.SourceType;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.util.List;
import java.util.Map;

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
}
