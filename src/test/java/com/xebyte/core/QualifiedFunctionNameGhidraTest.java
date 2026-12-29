package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.app.util.NamespaceUtils;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import org.junit.*;

import java.io.File;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * A function can be named by its namespaces, {@code Class::Method}, the way every tool
 * prints it (#737). The reference used to be read only as {@code <space>:<offset>}, and a
 * qualified {@code new_name} was stored as one simple name with the separators in it.
 */
public class QualifiedFunctionNameGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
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
        builder = GhidraTestPrograms.builder("qualified-names", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x100);
        for (String entry : List.of("0x1000", "0x1010", "0x1020")) {
            builder.setBytes(entry, "c3");
            builder.disassemble(entry, 1);
            builder.createFunction(entry);
        }
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        provider.trackOpenProgram(program);
        endpoints = new LinkedHashMap<>();
        CoreServices core = CoreServices.build(provider, new DirectThreadingStrategy());
        DocumentationApplyService documentation = new DocumentationApplyService(provider, core.function(),
            core.comment(), core.symbolLabel(), core.analysis(), null);
        for (EndpointDef endpoint : new AnnotationScanner(provider, core.function(), documentation).getEndpoints()) {
            endpoints.put(endpoint.path(), endpoint);
        }
    }

    @After public void tearDown() { builder.dispose(); }

    private Function at(long offset) {
        return program.getFunctionManager().getFunctionAt(builder.addr(offset));
    }

    private String rename(String oldName, String newName) throws Exception {
        return endpoints.get("/rename_function").handler()
            .handle(Map.of(), Map.of("old_name", oldName, "new_name", newName)).toJson();
    }

    private void put(long offset, String namespace, String name) throws Exception {
        int tx = program.startTransaction("setup");
        try {
            Namespace ns = NamespaceUtils.createNamespaceHierarchy(namespace, null, program, SourceType.USER_DEFINED);
            at(offset).getSymbol().setNameAndNamespace(name, ns, SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(tx, true);
        }
    }

    private Function resolve(String ref) {
        ServiceUtils.FunctionOrError found = ServiceUtils.getFunctionOrError(program, ref);
        assertFalse(found.message(), found.hasError());
        return found.function();
    }

    private void assertNamed(long offset, String namespace, String name) {
        assertEquals("simple name", name, at(offset).getName());
        assertEquals("namespace", namespace, at(offset).getParentNamespace().getName(true));
    }

    // ---- finding a function by its qualified name --------------------------------

    @Test public void aFunctionInANamespaceIsFoundByItsQualifiedName() throws Exception {
        put(0x1000, "Base::Hangar", "LoadHangarEntry");
        assertEquals(at(0x1000), resolve("Base::Hangar::LoadHangarEntry"));
        assertEquals("any case", at(0x1000), resolve("base::hangar::loadhangarentry"));
        assertEquals("innermost namespaces are enough", at(0x1000), resolve("Hangar::LoadHangarEntry"));
        assertEquals("for tools that need an address", builder.addr(0x1000),
            ServiceUtils.resolveFunctionAddress(program, "Base::Hangar::LoadHangarEntry"));
    }

    @Test public void theNamespaceTellsTwoFunctionsOfTheSameNameApart() throws Exception {
        put(0x1000, "CGame", "Init");
        put(0x1010, "CUi", "Init");
        assertEquals(at(0x1000), resolve("CGame::Init"));
        assertEquals(at(0x1010), resolve("CUi::Init"));
    }

    @Test public void aFullPathBeatsALongerOneEndingTheSameWay() throws Exception {
        put(0x1000, "Hangar", "Init");
        put(0x1010, "Base::Hangar", "Init");
        assertEquals(at(0x1000), resolve("Hangar::Init"));
    }

    @Test public void aPartialPathTwoFunctionsShareIsAmbiguous() throws Exception {
        put(0x1000, "North::Hangar", "Init");
        put(0x1010, "South::Hangar", "Init");
        String message = ServiceUtils.getFunctionOrError(program, "Hangar::Init").message();
        assertTrue(message, message.contains("ambiguous") && message.contains("North::Hangar")
            && message.contains("South::Hangar"));
    }

    @Test public void aNamespaceWithTemplateArgumentsIsNotSplitInsideThem() throws Exception {
        put(0x1000, "List<Base::Plane>", "PushBack");
        assertEquals(at(0x1000), resolve("List<Base::Plane>::PushBack"));
    }

    @Test public void theWrongNamespaceIsNotFoundAndSaysWhy() throws Exception {
        put(0x1000, "Hangar", "LoadHangarEntry");
        String message = ServiceUtils.getFunctionOrError(program, "Tower::LoadHangarEntry").message();
        assertTrue(message, message.contains("no function has that qualified name"));
    }

    @Test public void anAddressWithItsSpaceStillResolves() {
        String space = program.getAddressFactory().getDefaultAddressSpace().getName();
        assertEquals(at(0x1000), resolve(space + ":1000"));
    }

    // ---- renaming to a qualified name --------------------------------------------

    /** The reporter's two calls. */
    @Test public void theReportersTwoRenamesBuildTheNamespaces() throws Exception {
        rename("0x1000", "PlaneRegistry::LoadRegistryEntry");
        assertNamed(0x1000, "PlaneRegistry", "LoadRegistryEntry");
        String second = rename("PlaneRegistry::LoadRegistryEntry", "Hangar::PlaneRegistry::LoadRegistryEntry");
        assertNamed(0x1000, "Hangar::PlaneRegistry", "LoadRegistryEntry");
        assertTrue(second, second.contains("from 'PlaneRegistry::LoadRegistryEntry' to "
            + "'Hangar::PlaneRegistry::LoadRegistryEntry'"));
        assertFalse("no PascalCase complaint about the ::: " + second, second.contains("is not PascalCase"));
    }

    @Test public void anExistingClassIsReused() throws Exception {
        int tx = program.startTransaction("setup");
        GhidraClass hangar = program.getSymbolTable().createClass(null, "Hangar", SourceType.USER_DEFINED);
        program.endTransaction(tx, true);
        rename("0x1000", "Hangar::LoadHangarEntry");
        assertEquals(hangar, at(0x1000).getParentNamespace());
    }

    @Test public void aPlainNameLeavesTheFunctionInItsNamespace() throws Exception {
        put(0x1000, "Hangar", "LoadHangarEntry");
        rename("Hangar::LoadHangarEntry", "UnloadHangarEntry");
        assertNamed(0x1000, "Hangar", "UnloadHangarEntry");
    }

    @Test public void globalMovesTheFunctionOutOfItsNamespace() throws Exception {
        put(0x1000, "Hangar", "LoadHangarEntry");
        rename("Hangar::LoadHangarEntry", "Global::LoadHangarEntry");
        assertNamed(0x1000, "Global", "LoadHangarEntry");
        assertTrue(at(0x1000).getParentNamespace().isGlobal());
    }

    /** What rename_function itself used to produce: one simple name holding the separators. */
    @Test public void aNameStoredWithLiteralSeparatorsIsFoundAndRepaired() throws Exception {
        int tx = program.startTransaction("setup");
        at(0x1000).setName("Hangar::LoadHangarEntry", SourceType.USER_DEFINED);
        program.endTransaction(tx, true);
        rename("Hangar::LoadHangarEntry", "Hangar::LoadHangarEntry");
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
    }

    @Test public void separatorsInsideTemplateArgumentsDoNotMakeNamespaces() throws Exception {
        rename("0x1000", "LoadEntry<Base::Plane>");
        assertNamed(0x1000, "Global", "LoadEntry<Base::Plane>");
        rename("0x1010", "List<Base::Plane>::PushEntry");
        assertNamed(0x1010, "List<Base::Plane>", "PushEntry");
    }

    @Test public void anIncompletePathIsRefusedAndNothingChanges() throws Exception {
        for (String bad : List.of("Hangar::", "::LoadHangarEntry", "Base::::LoadHangarEntry", "Hangar:: ", " ")) {
            String response = rename("0x1000", bad);
            assertTrue(bad + " -> " + response, response.contains("\"error\""));
            assertNamed(0x1000, "Global", "FUN_00001000");
        }
        assertNull(program.getSymbolTable().getNamespace("Hangar", program.getGlobalNamespace()));
    }

    @Test public void aBatchRenameTakesQualifiedNamesBothWays() throws Exception {
        put(0x1000, "Hangar", "LoadHangarEntry");
        String response = endpoints.get("/rename_function").handler().handle(Map.of(), Map.of("renames",
            "[{\"old_name\":\"Hangar::LoadHangarEntry\",\"new_name\":\"Base::Hangar::LoadHangarEntry\"},"
            + "{\"address\":\"0x1010\",\"new_name\":\"Base::Hangar::UnloadHangarEntry\"}]")).toJson();
        assertFalse(response, response.contains("\"error\""));
        assertNamed(0x1000, "Base::Hangar", "LoadHangarEntry");
        assertNamed(0x1010, "Base::Hangar", "UnloadHangarEntry");
    }

    // ---- the tools that rename through rename_function ----------------------------

    @Test public void createFunctionOnAnExistingFunctionMovesItToo() throws Exception {
        String response = endpoints.get("/create_function").handler().handle(Map.of(),
            Map.of("address", "0x1000", "name", "Hangar::LoadHangarEntry")).toJson();
        assertFalse(response, response.contains("\"error\""));
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
    }

    @Test public void applyDocumentationMovesTheFunctionToo() throws Exception {
        String response = endpoints.get("/apply_documentation").handler().handle(Map.of(),
            Map.of("address", "0x1000", "name", "Hangar::LoadHangarEntry")).toJson();
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
        assertTrue(response, response.contains("\"errors\":[]"));
    }

    // ---- the tools that name a function themselves -------------------------------

    private String call(String path, Map<String, Object> body) throws Exception {
        return endpoints.get(path).handler().handle(Map.of(), body).toJson();
    }

    @Test public void createFunctionPutsANewFunctionInItsNamespace() throws Exception {
        builder.setBytes("0x1030", "c3");
        String response = call("/create_function", Map.of("address", "0x1030", "name", "Hangar::LoadHangarEntry"));
        assertNamed(0x1030, "Hangar", "LoadHangarEntry");
        assertTrue(response, response.contains("\"function_name\":\"Hangar::LoadHangarEntry\""));
        assertFalse("no complaint about the ::: " + response, response.contains("PascalCase"));
    }

    @Test public void createFunctionRefusesAnIncompletePathAndCreatesNothing() throws Exception {
        builder.setBytes("0x1030", "c3");
        String response = call("/create_function", Map.of("address", "0x1030", "name", "Hangar::"));
        assertTrue(response, response.contains("Incomplete qualified name"));
        assertNull(at(0x1030));
    }

    @Test public void createFunctionRepairsALiteralName() throws Exception {
        int tx = program.startTransaction("setup");
        at(0x1000).setName("Hangar::LoadHangarEntry", SourceType.USER_DEFINED);
        program.endTransaction(tx, true);
        call("/create_function", Map.of("address", "0x1000", "name", "Hangar::LoadHangarEntry"));
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
    }

    @Test public void batchRenameComponentsMovesTheFunction() throws Exception {
        String response = call("/batch_rename_function_components",
            Map.of("function", "0x1000", "function_name", "Hangar::LoadHangarEntry"));
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
        assertTrue(response, response.contains("\"function_renamed\":true"));
        response = call("/batch_rename_function_components", Map.of("function", "0x1000", "function_name", "Tower::"));
        assertTrue(response, response.contains("Incomplete qualified name"));
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
        response = call("/batch_rename_function_components", Map.of("function", "0x1000", "return_type", "int"));
        assertTrue(response, response.contains("\"function_renamed\":false"));
    }

    @Test public void aPrototypeNamesAnUnnamedFunctionInItsNamespace() throws Exception {
        String response = call("/set_function_prototype",
            Map.of("function_address", "0x1000", "prototype", "int Hangar::LoadHangarEntry(int count)"));
        assertFalse(response, response.contains("\"error\""));
        assertNamed(0x1000, "Hangar", "LoadHangarEntry");
        assertEquals("int", at(0x1000).getReturnType().getName());
    }

    @Test public void aPrototypeLeavesANamedFunctionWhereItIs() throws Exception {
        put(0x1000, "Tower", "GuideLanding");
        call("/set_function_prototype",
            Map.of("function_address", "0x1000", "prototype", "int Hangar::LoadHangarEntry(int count)"));
        assertNamed(0x1000, "Tower", "GuideLanding");
        assertNull(program.getSymbolTable().getNamespace("Hangar", program.getGlobalNamespace()));
    }

    @Test public void globalNamesAFunctionOutsideAnyNamespace() throws Exception {
        put(0x1000, "Hangar", "LoadHangarEntry");
        rename("0x1010", "LoadHangarEntry");
        assertEquals(at(0x1010), resolve("Global::LoadHangarEntry"));
        assertEquals("a rooted path", at(0x1000), resolve("Global::Hangar::LoadHangarEntry"));
        assertTrue("a rooted path is never a partial one",
            ServiceUtils.getFunctionOrError(program, "Global::Hangar").hasError());
    }

    /** #749 left this without a test: the Function ID gate judges the function's own name. */
    @Test public void theFunctionIdGateIgnoresTheNamespace() throws Exception {
        int tx = program.startTransaction("setup");
        program.getBookmarkManager().setBookmark(builder.addr(0x1000), "Analysis", "Function ID Analyzer",
            "Library Function - Single Match, _memcpy");
        program.endTransaction(tx, true);
        String response = rename("0x1000", "Hangar::HANGAR_LoadEntry");
        assertNamed(0x1000, "Global", "FUN_00001000");
        assertTrue(response, response.contains("fid_override"));
    }
}
