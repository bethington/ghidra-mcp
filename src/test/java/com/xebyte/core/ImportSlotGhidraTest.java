package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * An import-table slot is a pointer whose reference leads to an external location. That
 * reference is what names every call through the slot. Clearing or retyping the slot
 * replaces it with a plain memory reference, and each call then decompiles as
 * {@code (*(code *)&DAT_00018d20)()}.
 */
public class ImportSlotGhidraTest {
    private static final long SLOT = 0x403000;
    private static final long NEXT_SLOT = 0x403004;
    private static final long ORDINARY = 0x403100;

    private ProgramBuilder builder;
    private ProgramDB program;
    private DataTypeService service;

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
        builder = GhidraTestPrograms.builder("import-slot-fixture", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".text", "0x401000", 0x100);
        builder.createMemory(".rdata", "0x403000", 0x1000);
        // The slots hold name-table RVAs on disk, as in a real import table.
        builder.setBytes("0x403000", "20 8d 01 00 30 8d 01 00");
        int tx = program.startTransaction("Fixture import table");
        try {
            slot(SLOT, "win2Unicode");
            slot(NEXT_SLOT, "unicode2Win");
            program.getListing().createData(addr(ORDINARY), new PointerDataType(null, 4));
        } finally { program.endTransaction(tx, true); }
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.trackOpenProgram(program);
        service = new DataTypeService(provider, new DirectThreadingStrategy());
    }

    @After public void tearDown() { if (builder != null) builder.dispose(); }

    private void slot(long address, String function) throws Exception {
        program.getListing().createData(addr(address), new PointerDataType(null, 4));
        program.getReferenceManager().removeAllReferencesFrom(addr(address));
        program.getReferenceManager().addExternalReference(addr(address), "D2LANG.DLL", function,
                null, SourceType.IMPORTED, 0, RefType.DATA);
    }

    private Address addr(long value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void assertStillBound(long address) {
        Reference[] refs = program.getReferenceManager().getReferencesFrom(addr(address));
        assertEquals(1, refs.length);
        assertTrue("reference now leads to " + refs[0].getToAddress(), refs[0].isExternalReference());
    }

    @SuppressWarnings("unchecked") private static Map<String, Object> data(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return (Map<String, Object>) ((Response.Ok) response).data();
    }

    private static void assertRefused(Response response, String... slots) {
        Map<String, Object> result = data(response);
        assertEquals(result.toString(), "rejected", result.get("status"));
        assertEquals("import_slot", result.get("error"));
        String message = String.valueOf(result.get("message"));
        for (String slot : slots) assertTrue(message, message.contains(slot));
    }

    private Response setGlobal(long address, String name, String type, int count, String plate,
            boolean allowEvict) {
        return service.setGlobal(addr(address), name, type, count, plate, program, "", allowEvict);
    }

    private Response applyType(long address, String type, boolean clearExisting) {
        return service.applyDataType(addr(address), type, clearExisting, program, "", List.of(), "");
    }

    @Test public void setGlobalRefusesToRetypeASlot() {
        assertRefused(setGlobal(SLOT, "g_pWin2Unicode", "void *", 0,
                "Import slot for the win2Unicode function.", false), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void allowEvictDoesNotOpenTheSlot() {
        assertRefused(setGlobal(SLOT, "", "void *", 0, "", true), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void setGlobalRefusesAnArrayThatCoversSlots() {
        assertRefused(setGlobal(SLOT, "", "void *", 2, "", true), "win2Unicode", "unicode2Win");
        assertStillBound(SLOT);
        assertStillBound(NEXT_SLOT);
    }

    @Test public void setGlobalMayStillCommentASlot() {
        Map<String, Object> result = data(setGlobal(SLOT, "", "", 0,
                "Import slot for the win2Unicode function.", false));
        assertEquals(result.toString(), "success", result.get("status"));
        assertStillBound(SLOT);
    }

    @Test public void applyDataTypeRefusesASlot() {
        assertRefused(applyType(SLOT, "void *", true), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void applyDataTypeRefusesFromInsideASlot() {
        assertRefused(applyType(SLOT + 2, "byte", true), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void applyDataTypeRefusesAnUndefinedSlotWithoutClearing() throws Exception {
        int tx = program.startTransaction("Fixture undefined slot");
        try {
            program.getListing().clearCodeUnits(addr(SLOT), addr(SLOT + 3), false);
            program.getReferenceManager().addExternalReference(addr(SLOT), "D2LANG.DLL",
                    "win2Unicode", null, SourceType.IMPORTED, 0, RefType.DATA);
        } finally { program.endTransaction(tx, true); }
        assertRefused(applyType(SLOT, "void *", false), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void applyDataClassificationRefusesASlot() {
        assertRefused(service.applyDataClassification(addr(SLOT).toString(), "PRIMITIVE",
                "g_dwSlot", "", Map.of("type", "uint"), program), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void clearDataRefusesASlot() {
        assertRefused(service.clearData(addr(SLOT), 0, program), "win2Unicode");
        assertStillBound(SLOT);
    }

    @Test public void mergingDocumentationSkipsSlotsButStillTypesOtherData() throws Exception {
        ProgramBuilder sourceBuilder =
                GhidraTestPrograms.builder("import-slot-source", ProgramBuilder._X86, "windows");
        try {
            sourceBuilder.createMemory(".rdata", "0x403000", 0x1000);
            ProgramDB source = sourceBuilder.getProgram();
            int tx = source.startTransaction("Fixture retyped slot");
            try {
                source.getListing().createData(addr(SLOT), IntegerDataType.dataType);
                source.getListing().createData(addr(ORDINARY), IntegerDataType.dataType);
            } finally { source.endTransaction(tx, true); }
            var merge = new DocumentationHashService(new HeadlessProgramProvider(),
                    new DirectThreadingStrategy(), new BinaryComparisonService());
            Map<String, Object> result = data(merge.mergeProgramDocumentation(source, program, false));
            String skipped = String.valueOf(result.get("data_definitions_skipped"));
            assertTrue(skipped, skipped.contains("reason=import_slot") && skipped.contains("win2Unicode"));
        } finally { sourceBuilder.dispose(); }
        assertStillBound(SLOT);
        assertEquals("int", program.getListing().getDefinedDataAt(addr(ORDINARY)).getDataType().getName());
    }

    @Test public void ordinaryPointersAreStillWritable() {
        assertEquals("success", data(setGlobal(ORDINARY, "g_pUnitList", "void *", 0,
                "Pointer to the first unit list.", false)).get("status"));
        assertEquals("success", data(applyType(ORDINARY, "int *", true)).get("status"));
    }

    @Test public void auditReportsASlotAsNotApplicable() {
        Map<String, Object> audit = DataTypeService.auditGlobalAt(program, addr(SLOT));
        assertEquals(audit.toString(), false, audit.get("applicable"));
        assertEquals("import_slot", audit.get("reason"));
        assertEquals(List.of(), audit.get("issues"));
        assertEquals(false, audit.get("fully_documented"));
        assertNull(DataTypeService.scoreGlobalCompletenessAt(program, addr(SLOT)).get("score"));
        assertEquals(true, DataTypeService.auditGlobalAt(program, addr(ORDINARY)).get("applicable"));
    }

    @Test public void functionAuditCountsASlotAsNotApplicable() throws Exception {
        // MOV EAX,[slot]; MOV ECX,[ordinary]; RET
        builder.setBytes("0x401000", "a1 00 30 40 00 8b 0d 00 31 40 00 c3");
        builder.disassemble("0x401000", 12);
        Function function = builder.createFunction("0x401000");
        Map<?, ?> summary = (Map<?, ?>) data(service.auditGlobalsInFunction(function, program)).get("summary");
        assertEquals(summary.toString(), 2, summary.get("total"));
        assertEquals(1, summary.get("not_applicable"));
        assertEquals(Map.of("import_slot", 1), summary.get("not_applicable_reasons"));
        assertEquals(1, summary.get("with_issues"));
    }
}
