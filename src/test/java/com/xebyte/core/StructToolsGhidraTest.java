package com.xebyte.core;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.data.*;
import org.junit.*;

import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * The four struct-tool bugs reported together on 2026-12-15 (#721-#724), each
 * reproduced the way the reporter hit it: through the endpoint, with the
 * parameter spellings a caller actually sends.
 */
public class StructToolsGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private DataTypeService service;
    private Map<String, EndpointDef> endpoints;

    @BeforeClass public static void initialize() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests", installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)), configuration);
        }
    }

    @Before public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("struct-tools", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".data", "0x1000", 256);
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        provider.trackOpenProgram(program);
        service = new DataTypeService(provider, new DirectThreadingStrategy());
        endpoints = new LinkedHashMap<>();
        for (EndpointDef endpoint : new AnnotationScanner(provider, service).getEndpoints()) {
            endpoints.put(endpoint.path(), endpoint);
        }
    }

    @After public void tearDown() { builder.dispose(); }

    private Response call(String path, Map<String, Object> body) throws Exception {
        return endpoints.get(path).handler().handle(Map.of(), body);
    }

    private Response get(String path, Map<String, String> query) throws Exception {
        return endpoints.get(path).handler().handle(query, Map.of());
    }

    private static JsonObject ok(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return JsonParser.parseString(response.toJson()).getAsJsonObject();
    }

    private DataTypeManager dtm() { return program.getDataTypeManager(); }

    private Structure struct(String path) { return (Structure) dtm().getDataType(path); }

    private void createReproPair() throws Exception {
        ok(call("/create_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"x\", \"type\": \"int\", \"offset\": 0}]")));
        ok(call("/create_struct", Map.of("name", "_ReproParent", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"child\", \"type\": \"_ReproChild\", \"offset\": 0},"
                + " {\"name\": \"pChild\", \"type\": \"_ReproChild *\", \"offset\": 4}]")));
    }

    // ---- #721 -----------------------------------------------------------------

    @Test public void createStructHonoursTheCategorySpellingTheReporterSent() throws Exception {
        JsonObject created = ok(call("/create_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "description", "Temporary repro struct",
            "fields", "[{\"name\": \"x\", \"type\": \"int\", \"offset\": 0}]")));
        assertNotNull("must land in the named category", struct("/ghidra-mcp/_ReproChild"));
        assertEquals("Temporary repro struct", struct("/ghidra-mcp/_ReproChild").getDescription());
        assertNull("must not land in the root", dtm().getDataType("/_ReproChild"));
        assertEquals("/ghidra-mcp/_ReproChild", created.get("path").getAsString());
        assertEquals("/ghidra-mcp", created.get("category").getAsString());
    }

    @Test public void createStructStillHonoursCategoryPath() throws Exception {
        ok(call("/create_struct", Map.of("name", "S", "category_path", "/Types",
            "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        assertNotNull(struct("/Types/S"));
    }

    @Test public void theOtherTypeCreatorsAcceptCategoryToo() throws Exception {
        ok(call("/create_enum", Map.of("name", "Mode", "category", "/Types", "values", "{\"A\": 1}")));
        assertNotNull(dtm().getDataType("/Types/Mode"));
        ok(call("/create_union", Map.of("name", "U", "category", "/Types",
            "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        assertNotNull(dtm().getDataType("/Types/U"));
        ok(call("/create_function_signature", Map.of("name", "Callback", "category", "/Types",
            "return_type", "int", "parameters", "[]")));
        assertNotNull(dtm().getDataType("/Types/Callback"));
        ok(call("/create_data_type_category", Map.of("category", "/Made")));
        assertNotNull(dtm().getCategory(new CategoryPath("/Made")));
        ok(call("/move_data_type_to_category", Map.of("type_name", "U", "category", "/Made")));
        assertNotNull(dtm().getDataType("/Made/U"));
    }

    @Test public void recreateStructKeepsOrReplacesTheDescription() throws Exception {
        ok(call("/create_struct", Map.of("name", "S", "description", "original",
            "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        ok(call("/recreate_struct", Map.of("name", "S", "force", true,
            "fields", "[{\"name\": \"a\", \"type\": \"short\"}]")));
        assertEquals("original", struct("/S").getDescription());
        ok(call("/recreate_struct", Map.of("name", "S", "force", true, "description", "rewritten",
            "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        assertEquals("rewritten", struct("/S").getDescription());
    }

    @Test public void recreateStructHonoursCategory() throws Exception {
        ok(call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"x\", \"type\": \"int\", \"offset\": 0}]")));
        assertNotNull(struct("/ghidra-mcp/_ReproChild"));
        assertNull(dtm().getDataType("/_ReproChild"));
    }

    @Test public void recreateStructInACategoryLeavesASameNamedTypeElsewhereAlone() throws Exception {
        ok(call("/create_struct", Map.of("name", "S", "category", "/A", "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        ok(call("/recreate_struct", Map.of("name", "S", "category", "/B",
            "fields", "[{\"name\": \"b\", \"type\": \"short\"}]")));
        assertEquals(4, struct("/A/S").getLength());
        assertEquals(2, struct("/B/S").getLength());
    }

    // ---- #722 -----------------------------------------------------------------

    @Test public void recreateStructReplacesInPlaceAndKeepsDependentsValid() throws Exception {
        createReproPair();
        Structure child = struct("/ghidra-mcp/_ReproChild");
        Structure parent = struct("/ghidra-mcp/_ReproParent");

        JsonObject result = ok(call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "force", true,
            "fields", "[{\"name\": \"x\", \"type\": \"int\", \"offset\": 0},"
                + " {\"name\": \"y\", \"type\": \"int\", \"offset\": 4}]")));

        assertSame("the type is edited, not deleted and re-added", child, struct("/ghidra-mcp/_ReproChild"));
        assertEquals(8, child.getLength());
        assertEquals(2, child.getNumDefinedComponents());

        DataTypeComponent embedded = parent.getComponentAt(0);
        DataTypeComponent pointer = parent.getComponentAt(4);
        assertFalse("embedded field went -BAD-", embedded.getDataType() instanceof BadDataType);
        assertFalse("pointer field went -BAD-", pointer.getDataType() instanceof BadDataType);
        assertSame(child, embedded.getDataType());
        assertSame(child, ((Pointer) pointer.getDataType()).getDataType());
        assertNull(embedded.getComment());
        assertNull(pointer.getComment());
        assertEquals("pChild", pointer.getFieldName());

        // The embedded copy has 4 bytes of room before pChild and the child now
        // needs 8. Ghidra will not overwrite the neighbour, so the caller is told.
        assertTrue(result.toString(), result.has("warnings"));
        assertTrue(result.toString(), result.get("warnings").toString().contains("_ReproParent"));
    }

    @Test public void recreateStructGrowsAnEmbeddedCopyWhenThereIsRoom() throws Exception {
        ok(call("/create_struct", Map.of("name", "Child", "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        ok(call("/create_struct", Map.of("name", "Parent",
            "fields", "[{\"name\": \"child\", \"type\": \"Child\", \"offset\": 0}]")));
        JsonObject result = ok(call("/recreate_struct", Map.of("name", "Child", "force", true,
            "fields", "[{\"name\": \"x\", \"type\": \"int\"}, {\"name\": \"y\", \"type\": \"int\"}]")));
        assertEquals(8, struct("/Parent").getComponentAt(0).getLength());
        assertEquals(8, struct("/Parent").getLength());
        assertFalse(result.toString(), result.has("warnings"));
    }

    @Test public void recreateStructStillRefusesAFullTypeWithoutForce() throws Exception {
        createReproPair();
        Response refused = call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"y\", \"type\": \"short\"}]"));
        assertTrue(refused.toJson(), refused instanceof Response.Err);
        assertEquals(4, struct("/ghidra-mcp/_ReproChild").getLength());
    }

    @Test public void aFailedRecreateLeavesTheOriginalUntouched() throws Exception {
        createReproPair();
        Structure child = struct("/ghidra-mcp/_ReproChild");
        String fieldName = child.getComponent(0).getFieldName();
        Response failed = call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "force", true, "fields", "[{\"name\": \"y\", \"type\": \"NoSuchType\"}]"));
        assertTrue(failed.toJson(), failed instanceof Response.Err);
        assertSame(child, struct("/ghidra-mcp/_ReproChild"));
        assertEquals(1, child.getNumDefinedComponents());
        assertEquals(fieldName, child.getComponent(0).getFieldName());
        assertEquals(4, child.getLength());
        assertSame(child, struct("/ghidra-mcp/_ReproParent").getComponentAt(0).getDataType());
    }

    @Test public void recreateStructReplacesAPlaceholderStubInPlace() throws Exception {
        Structure stub = new StructureDataType(new CategoryPath("/Demangler/ns"), "Foo", 1, dtm());
        int tx = program.startTransaction("stub");
        Structure stored;
        try {
            stored = (Structure) dtm().addDataType(stub, null);
            dtm().addDataType(new PointerDataType(stored, dtm()), null);
        } finally {
            program.endTransaction(tx, true);
        }
        ok(call("/recreate_struct", Map.of("name", "Foo",
            "fields", "[{\"name\": \"a\", \"type\": \"int\"}, {\"name\": \"b\", \"type\": \"int\"}]")));
        assertSame(stored, dtm().getDataType("/Demangler/ns/Foo"));
        assertEquals(8, stored.getLength());
    }

    @Test public void recreateStructOverANonStructureReportsTheSameShape() throws Exception {
        ok(call("/create_enum", Map.of("name", "E", "category", "/Types", "values", "{\"A\": 1}")));
        JsonObject result = ok(call("/recreate_struct", Map.of("name", "E", "category", "/Types", "force", true,
            "size", 16, "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        assertTrue(dtm().getDataType("/Types/E") instanceof Structure);
        assertEquals(16, dtm().getDataType("/Types/E").getLength());
        assertEquals("/Types/E", result.get("path").getAsString());
        assertEquals("/Types", result.get("category").getAsString());
        assertEquals("deleted_and_created", result.get("mode").getAsString());
        assertEquals(16, result.get("size").getAsInt());
    }

    @Test public void recreateStructReportsHowItReplaced() throws Exception {
        createReproPair();
        JsonObject replaced = ok(call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "force", true, "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        assertEquals("replaced_in_place", replaced.get("mode").getAsString());
        JsonObject created = ok(call("/recreate_struct", Map.of("name", "Fresh",
            "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        assertEquals("created", created.get("mode").getAsString());
        assertEquals("/Fresh", created.get("path").getAsString());
        assertEquals("/", created.get("category").getAsString());
    }

    @Test public void recreateStructAppliesTheMinimumSize() throws Exception {
        createReproPair();
        ok(call("/recreate_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp", "force", true,
            "size", 16, "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        assertEquals(16, struct("/ghidra-mcp/_ReproChild").getLength());
    }

    /** Run a direct type edit in its own transaction. */
    private void edit(Runnable change) {
        int tx = program.startTransaction("edit");
        try {
            change.run();
        } finally {
            program.endTransaction(tx, true);
        }
    }

    @Test public void recreateStructOverANonStructureAcceptsAPathAsTheName() throws Exception {
        ok(call("/create_enum", Map.of("name", "E", "category", "/Types", "values", "{\"A\": 1}")));
        JsonObject result = ok(call("/recreate_struct", Map.of("name", "/Types/E", "force", true,
            "size", 16, "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        assertTrue(dtm().getDataType("/Types/E") instanceof Structure);
        assertEquals(16, struct("/Types/E").getLength());
        assertEquals("/Types/E", result.get("path").getAsString());
        for (DataType inRoot : dtm().getCategory(CategoryPath.ROOT).getDataTypes()) {
            assertFalse("stray " + inRoot.getName(), inRoot instanceof Structure);
        }
    }

    @Test public void recreateStructOverANonStructureStaysInItsCategory() throws Exception {
        ok(call("/create_enum", Map.of("name", "E", "category", "/Types", "values", "{\"A\": 1}")));
        ok(call("/recreate_struct", Map.of("name", "E", "force", true,
            "fields", "[{\"name\": \"a\", \"type\": \"int\"}]")));
        assertTrue(dtm().getDataType("/Types/E") instanceof Structure);
        assertNull(dtm().getDataType("/E"));
    }

    @Test public void aFailedRecreateOverANonStructureLeavesItAndItsUsersAlone() throws Exception {
        ok(call("/create_enum", Map.of("name", "E", "category", "/Types", "values", "{\"A\": 1}")));
        ok(call("/create_struct", Map.of("name", "User", "fields", "[{\"name\": \"e\", \"type\": \"E\"}]")));
        // E is gone by the time the new fields are resolved, so it cannot refer to itself.
        for (String type : new String[] {"NoSuchType", "E"}) {
            Response failed = call("/recreate_struct", Map.of("name", "/Types/E", "force", true,
                "fields", "[{\"name\": \"a\", \"type\": \"" + type + "\"}]"));
            assertTrue(failed.toJson(), failed instanceof Response.Err);
            assertTrue(dtm().getDataType("/Types/E") instanceof ghidra.program.model.data.Enum);
            assertEquals("E", struct("/User").getComponentAt(0).getDataType().getName());
        }
    }

    @Test public void recreateStructWarnsAboutATruncatedCopyFurtherUp() throws Exception {
        ok(call("/create_struct", Map.of("name", "Child", "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        ok(call("/create_struct", Map.of("name", "Parent",
            "fields", "[{\"name\": \"child\", \"type\": \"Child\", \"offset\": 0}]")));
        ok(call("/create_struct", Map.of("name", "Grandparent",
            "fields", "[{\"name\": \"parent\", \"type\": \"Parent\", \"offset\": 0},"
                + " {\"name\": \"next\", \"type\": \"int\", \"offset\": 4}]")));
        JsonObject result = ok(call("/recreate_struct", Map.of("name", "Child", "force", true,
            "fields", "[{\"name\": \"x\", \"type\": \"int\"}, {\"name\": \"y\", \"type\": \"int\"}]")));
        assertEquals("Parent had room", 8, struct("/Parent").getLength());
        assertEquals("Grandparent did not", 4, struct("/Grandparent").getComponentAt(0).getLength());
        assertTrue(result.toString(), result.has("warnings"));
        assertEquals(1, result.getAsJsonArray("warnings").size());
        assertTrue(result.toString(), result.get("warnings").toString().contains("/Grandparent"));
    }

    /** Child {char, int} packed, inside a packed Parent {char, Child}. */
    private void createPackedPair() throws Exception {
        ok(call("/create_struct", Map.of("name", "Child",
            "fields", "[{\"name\": \"c\", \"type\": \"char\"}, {\"name\": \"x\", \"type\": \"int\"}]")));
        edit(() -> struct("/Child").setPackingEnabled(true));
        ok(call("/create_struct", Map.of("name", "Parent",
            "fields", "[{\"name\": \"c\", \"type\": \"char\"}, {\"name\": \"child\", \"type\": \"Child\"}]")));
        edit(() -> struct("/Parent").setPackingEnabled(true));
        assertEquals(4, struct("/Parent").getDefinedComponents()[1].getOffset());
    }

    @Test public void recreateStructKeepsAPackedStructPacked() throws Exception {
        createPackedPair();
        for (String fields : new String[] {
                "[{\"name\": \"c\", \"type\": \"char\"}, {\"name\": \"y\", \"type\": \"int\"}]",
                "[{\"name\": \"c\", \"type\": \"char\", \"offset\": 0},"
                    + " {\"name\": \"y\", \"type\": \"int\", \"offset\": 4}]"}) {
            JsonObject result = ok(call("/recreate_struct", Map.of("name", "Child", "force", true, "fields", fields)));
            assertTrue(struct("/Child").isPackingEnabled());
            assertEquals(4, struct("/Child").getDefinedComponents()[1].getOffset());
            assertEquals(8, struct("/Child").getLength());
            assertEquals(4, struct("/Parent").getDefinedComponents()[1].getOffset());
            assertFalse(result.toString(), result.has("warnings"));
        }
    }

    @Test public void recreateStructKeepsExplicitPackingAndAlignment() throws Exception {
        createPackedPair();
        edit(() -> {
            struct("/Child").setExplicitPackingValue(2);
            struct("/Child").setExplicitMinimumAlignment(16);
        });
        ok(call("/recreate_struct", Map.of("name", "Child", "force", true,
            "fields", "[{\"name\": \"c\", \"type\": \"char\"}, {\"name\": \"y\", \"type\": \"int\"}]")));
        assertEquals(2, struct("/Child").getExplicitPackingValue());
        assertEquals(16, struct("/Child").getExplicitMinimumAlignment());
        assertEquals(2, struct("/Child").getDefinedComponents()[1].getOffset());
        assertEquals(16, struct("/Parent").getDefinedComponents()[1].getOffset());
    }

    @Test public void recreateStructKeepsTheAlignmentOfAnUnpackedStruct() throws Exception {
        createPackedPair();
        edit(() -> {
            struct("/Child").setPackingEnabled(false);
            struct("/Child").setExplicitMinimumAlignment(8);
        });
        ok(call("/recreate_struct", Map.of("name", "Child", "force", true,
            "fields", "[{\"name\": \"y\", \"type\": \"int\"}]")));
        assertFalse(struct("/Child").isPackingEnabled());
        assertEquals(4, struct("/Child").getLength());
        assertEquals(8, struct("/Parent").getDefinedComponents()[1].getOffset());
    }

    @Test public void recreateStructTurnsPackingOffOnlyWhenTheRequestNeedsIt() throws Exception {
        createPackedPair();
        JsonObject moved = ok(call("/recreate_struct", Map.of("name", "Child", "force", true,
            "fields", "[{\"name\": \"c\", \"type\": \"char\", \"offset\": 0},"
                + " {\"name\": \"y\", \"type\": \"int\", \"offset\": 12}]")));
        assertEquals("the requested offset wins", 12, struct("/Child").getDefinedComponents()[1].getOffset());
        assertFalse(struct("/Child").isPackingEnabled());
        assertTrue(moved.toString(), moved.get("warnings").toString().contains("packing"));
        assertEquals("the parent's field stays put", 4, struct("/Parent").getDefinedComponents()[1].getOffset());

        edit(() -> struct("/Child").setPackingEnabled(true));
        JsonObject sized = ok(call("/recreate_struct", Map.of("name", "Child", "force", true, "size", 32,
            "fields", "[{\"name\": \"c\", \"type\": \"char\"}, {\"name\": \"y\", \"type\": \"int\"}]")));
        assertEquals("the requested size wins", 32, struct("/Child").getLength());
        assertEquals(4, struct("/Child").getDefinedComponents()[1].getOffset());
        assertTrue(sized.toString(), sized.get("warnings").toString().contains("packing"));
        assertEquals(4, struct("/Parent").getDefinedComponents()[1].getOffset());
    }

    // ---- #723 -----------------------------------------------------------------

    private void deleteChildLeavingBadFields() {
        int tx = program.startTransaction("delete child");
        try {
            assertTrue(dtm().remove(struct("/ghidra-mcp/_ReproChild")));
        } finally {
            program.endTransaction(tx, true);
        }
    }

    @Test public void retypingARepairedFieldDropsGhidrasDeletedTypeComment() throws Exception {
        createReproPair();
        deleteChildLeavingBadFields();
        Structure parent = struct("/ghidra-mcp/_ReproParent");
        assertEquals("Type '_ReproChild *' was deleted", parent.getComponentAt(4).getComment());

        ok(call("/create_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"x\", \"type\": \"int\", \"offset\": 0}]")));
        ok(call("/modify_struct_field", Map.of("struct_name", "_ReproParent",
            "field_name", "pChild", "new_type", "_ReproChild *")));
        DataTypeComponent repaired = parent.getComponentAt(4);
        assertEquals("_ReproChild *", repaired.getDataType().getName());
        assertNull(repaired.getComment());
    }

    @Test public void retypingKeepsTheCallersOwnCommentBehindTheMarker() throws Exception {
        createReproPair();
        int tx = program.startTransaction("comment");
        try {
            struct("/ghidra-mcp/_ReproParent").getComponentAt(4).setComment("owner back-pointer");
        } finally {
            program.endTransaction(tx, true);
        }
        deleteChildLeavingBadFields();
        Structure parent = struct("/ghidra-mcp/_ReproParent");
        assertEquals("Type '_ReproChild *' was deleted; owner back-pointer", parent.getComponentAt(4).getComment());

        ok(call("/create_struct", Map.of("name", "_ReproChild", "category", "/ghidra-mcp",
            "fields", "[{\"name\": \"x\", \"type\": \"int\"}]")));
        ok(call("/modify_struct_field", Map.of("struct_name", "_ReproParent",
            "field_name", "pChild", "new_type", "_ReproChild *")));
        assertEquals("owner back-pointer", parent.getComponentAt(4).getComment());
    }

    @Test public void renamingAloneLeavesTheCommentAlone() throws Exception {
        createReproPair();
        deleteChildLeavingBadFields();
        ok(call("/modify_struct_field", Map.of("struct_name", "_ReproParent",
            "field_name", "pChild", "new_name", "pOwner")));
        assertEquals("Type '_ReproChild *' was deleted",
            struct("/ghidra-mcp/_ReproParent").getComponentAt(4).getComment());
    }

    @Test public void stripDeletedTypeMarkersHandlesEveryShape() {
        assertNull(DataTypeService.stripDeletedTypeMarkers(null));
        assertNull(DataTypeService.stripDeletedTypeMarkers("Type 'A' was deleted"));
        assertEquals("note", DataTypeService.stripDeletedTypeMarkers("Type 'A' was deleted; note"));
        assertEquals("note", DataTypeService.stripDeletedTypeMarkers("Type 'B *' was deleted; Type 'A' was deleted; note"));
        assertEquals("note", DataTypeService.stripDeletedTypeMarkers("Type 'it's' was deleted; note"));
        assertEquals("keeps Type 'A' was deleted in the middle",
            DataTypeService.stripDeletedTypeMarkers("keeps Type 'A' was deleted in the middle"));
        assertEquals("plain", DataTypeService.stripDeletedTypeMarkers("plain"));
    }

    // ---- #724 -----------------------------------------------------------------

    @Test public void structLayoutReturnsFieldComments() throws Exception {
        ok(call("/create_struct", Map.of("name", "S", "category", "/Types",
            "fields", "[{\"name\": \"a\", \"type\": \"int\", \"comment\": \"documented\"},"
                + " {\"name\": \"b\", \"type\": \"int\"}]")));
        JsonObject layout = ok(get("/get_struct_layout", Map.of("struct_name", "S")));
        JsonArray fields = layout.getAsJsonArray("fields");
        assertEquals("documented", fields.get(0).getAsJsonObject().get("comment").getAsString());
        assertFalse(fields.get(1).getAsJsonObject().has("comment"));
        assertEquals("/Types/S", layout.get("path").getAsString());
        assertEquals("/Types", layout.get("category").getAsString());
    }

    @Test public void structLayoutShowsWhyAFieldIsBad() throws Exception {
        createReproPair();
        deleteChildLeavingBadFields();
        JsonObject layout = ok(get("/get_struct_layout", Map.of("struct_name", "_ReproParent")));
        JsonObject bad = layout.getAsJsonArray("fields").get(0).getAsJsonObject();
        assertEquals("-BAD-", bad.get("type").getAsString());
        assertEquals("Type '_ReproChild' was deleted", bad.get("comment").getAsString());
    }
}
