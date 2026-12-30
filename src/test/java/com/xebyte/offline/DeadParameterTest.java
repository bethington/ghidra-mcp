package com.xebyte.offline;

import junit.framework.AssertionFailedError;
import junit.framework.TestCase;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * A parameter the server advertises must be a parameter the server reads.
 *
 * <p>An inert parameter is worse than a missing one. A missing parameter is
 * absent from {@code /mcp/schema}, so a model never reaches for it. An inert
 * one appears in the schema as a real switch: the model sets it, the call
 * succeeds, and the model then reasons about a result it believes it
 * configured. Nothing in the response says otherwise.
 *
 * <p>Found live on 2026-08-30 by a parameter-documentation sweep, which turned
 * up nine such parameters across six endpoints -- among them
 * {@code capture_output} on {@code /run_ghidra_script} (output was always
 * returned), {@code force_individual} on {@code /rename_variables} (the batch
 * path ran regardless, including for an in-tree caller that explicitly asked
 * for individual mode), and {@code host}/{@code port} on
 * {@code /server/connect} (vestiges of a connection model replaced by
 * {@code GHIDRA_SERVER_HOST}/{@code GHIDRA_SERVER_PORT}). Prompt-level care
 * had not caught any of them in the years they were live, which is the case
 * for enforcing it in the test layer instead.
 *
 * <p>The check is deliberately crude and therefore cheap: for every
 * {@code @McpTool} method, each {@code @Param}'s Java identifier must appear
 * at least once in the code of that method's body; a mention in a comment or a
 * string does not count. It cannot tell a parameter that is read from one that is
 * read and then ignored, but it catches the whole class of "declared and never
 * used again", which is what all nine were.
 *
 * <p>Pure source-text -- no Ghidra runtime or program required.
 */
public class DeadParameterTest extends TestCase {

    /** Root of the annotated service sources. */
    // Through ProjectSource, never a repo-relative path handed to the file system
    // directly: that anchors on the JVM working directory and breaks under any
    // runner that does not set it to the project dir. ProjectSourceTest enforces
    // it repo-wide.
    private static final Path SRC = ProjectSource.mainSourceRoot();

    /**
     * Parameters that are genuinely declared and never read, each with the
     * reason it is tolerated rather than fixed. These are a real backlog, not
     * a dumping ground: every entry is an endpoint whose schema currently
     * advertises a control that does nothing. An addition to this list should
     * be a deliberate, argued decision -- the default answer to a new dead
     * parameter is to wire it up or to delete it.
     *
     * <p>Keyed {@code <tool path>#<parameter name>}.
     */
    private static final Map<String, String> KNOWN_INERT = new LinkedHashMap<>();
    static {
        KNOWN_INERT.put("/list_data_items_by_xrefs#format",
            "Documented no-op: kept so older callers that still pass format=text do not break. "
                + "Every response is JSON regardless. Removal is a breaking change with no benefit.");
        KNOWN_INERT.put("/find_next_undefined_function#criteria",
            "Never implemented. The endpoint scans forward from an address with fixed criteria. "
                + "Wiring it needs a decision about what the criteria vocabulary is.");
        KNOWN_INERT.put("/get_valid_data_types#category",
            "Never implemented. The endpoint returns the full built-in type vocabulary unfiltered.");
        KNOWN_INERT.put("/import_data_types#format",
            "Only C source is parseable (via Ghidra's CParser); the parameter anticipates other "
                + "formats that do not exist. Either validate it or remove it.");
        KNOWN_INERT.put("/detect_crypto_constants#program",
            "Placeholder endpoint; program is resolved by EntityParams but the stub implementation "
                + "does not read it yet.");
        KNOWN_INERT.put("/find_dead_code#program",
            "Placeholder endpoint; program is resolved by EntityParams but the stub implementation "
                + "does not read it yet.");
        KNOWN_INERT.put("/get_valid_data_types#program",
            "Returns a static built-in type vocabulary; program is resolved by EntityParams but unused.");
    }

    /** One {@code @Param} found on one {@code @McpTool} method. */
    private record Param(String file, String toolPath, String paramName, String identifier) {
        String key() {
            return toolPath + "#" + paramName;
        }

        @Override
        public String toString() {
            return key() + " (Java identifier '" + identifier + "' in " + file + ")";
        }
    }

    private static final Pattern MCP_TOOL = Pattern.compile("@McpTool\\s*\\(");
    private static final Pattern METHOD_OPEN = Pattern.compile(
        "(?:\\s*@[\\w.]+(?:\\s*\\([^()]*\\))?)*[^(){};@]*\\(");
    private static final Pattern PARAM = Pattern.compile("@Param\\s*\\(");
    private static final Pattern TOOL_PATH = Pattern.compile("path\\s*=\\s*\"([^\"]+)\"");
    private static final Pattern PARAM_VALUE = Pattern.compile("value\\s*=\\s*\"([^\"]+)\"");
    private static final Pattern FIRST_STRING = Pattern.compile("\"([^\"]+)\"");
    /** Rest of a parameter declaration: modifiers, {@code <type> <identifier>}, then , or ). */
    private static final Pattern DECLARATION = Pattern.compile(
        "\\A\\s*(?:final\\s+|@[\\w.]+(?:\\s*\\([^()]*\\))?\\s+)*[\\w.<>\\[\\],\\s?]+?\\s+(\\w+)\\s*[,)]");

    /**
     * Index of the delimiter closing the one that opens at {@code start}.
     *
     * @param s     text to scan
     * @param start index of the opening delimiter
     * @param open  opening delimiter
     * @param close closing delimiter
     * @return index of the matching close, or -1 if unbalanced
     */
    private static int matchClose(String s, int start, char open, char close) {
        int depth = 0;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == open) {
                depth++;
            } else if (c == close) {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    /**
     * Every {@code @Param} on every {@code @McpTool} method whose identifier is
     * never mentioned again inside that method's body.
     *
     * @return the inert parameters found, in source order
     * @throws IOException if a source file cannot be read
     */
    private static List<Param> findInertParams() throws IOException {
        List<Param> inert = new ArrayList<>();
        List<Path> files;
        try (Stream<Path> walk = Files.walk(SRC)) {
            files = walk.filter(p -> p.toString().endsWith(".java"))
                        .sorted()
                        .toList();
        }

        for (Path file : files) {
            inert.addAll(inertParamsIn(file.getFileName().toString(), ProjectSource.read(file)));
        }
        return inert;
    }

    /** Comments and literals. Text blocks come first, or their quotes pair up wrongly. */
    private static final Pattern NOT_CODE = Pattern.compile(
        "(?s)\"\"\".*?\"\"\"|\"(?:\\\\.|[^\"\\\\\n])*+\"|'(?:\\\\.|[^'\\\\\n])*+'|//[^\n]*+|/\\*.*?\\*/");

    /** {@code src} with comments and literals blanked out, every other character where it was. */
    private static String codeOnly(String src) {
        return NOT_CODE.matcher(src).replaceAll(m -> " ".repeat(m.group().length()));
    }

    /** Fails the test: a tool or parameter that is skipped would be reported as clean. */
    private static void unreadable(String fileName, String src, int at, String reason) {
        long line = 1 + src.substring(0, at).chars().filter(c -> c == '\n').count();
        fail(fileName + ":" + line + ": the dead-parameter scan cannot check this annotation: " + reason);
    }

    /** The same check on one file's text. */
    private static List<Param> inertParamsIn(String fileName, String src) {
        List<Param> inert = new ArrayList<>();
        // Structure and reads come from the code; names and paths are literals, so they
        // come from the source at the same offsets.
        String code = codeOnly(src);
        Matcher tools = MCP_TOOL.matcher(code);
        while (tools.find()) {
            int annClose = matchClose(code, tools.end() - 1, '(', ')');
            if (annClose < 0) unreadable(fileName, src, tools.start(), "the annotation is not closed");
            String annotation = src.substring(tools.start(), annClose + 1);
            Matcher pathMatcher = TOOL_PATH.matcher(annotation);
            String toolPath = pathMatcher.find() ? pathMatcher.group(1) : "<unknown>";

            // The method's name and the parenthesis after it, past any other annotation.
            Matcher method = METHOD_OPEN.matcher(code).region(annClose + 1, code.length());
            int sigOpen = method.lookingAt() ? method.end() - 1 : -1;
            if (sigOpen < 0) unreadable(fileName, src, tools.start(), "no method signature follows it");
            int sigClose = matchClose(code, sigOpen, '(', ')');
            if (sigClose < 0) unreadable(fileName, src, tools.start(), "the signature is not closed");
            String signature = src.substring(sigOpen, sigClose + 1);
            String signatureCode = code.substring(sigOpen, sigClose + 1);

            int bodyOpen = code.indexOf('{', sigClose);
            if (bodyOpen < 0 || code.substring(sigClose, bodyOpen).contains(";")) {
                unreadable(fileName, src, tools.start(), "no method body follows it");
            }
            int bodyClose = matchClose(code, bodyOpen, '{', '}');
            if (bodyClose < 0) unreadable(fileName, src, tools.start(), "the body is not closed");
            String body = code.substring(bodyOpen, bodyClose + 1);

            Matcher params = PARAM.matcher(signatureCode);
            while (params.find()) {
                int pClose = matchClose(signatureCode, params.end() - 1, '(', ')');
                String annotationArgs = signature.substring(params.end(), pClose + 1);
                Matcher decl = DECLARATION.matcher(signatureCode.substring(pClose + 1));
                if (!decl.find()) {
                    unreadable(fileName, src, sigOpen + params.start(), "cannot read the declaration");
                }
                String identifier = decl.group(1);

                Matcher named = PARAM_VALUE.matcher(annotationArgs);
                String paramName;
                if (named.find()) {
                    paramName = named.group(1);
                } else {
                    Matcher first = FIRST_STRING.matcher(annotationArgs);
                    paramName = first.find() ? first.group(1) : identifier;
                }

                if (!Pattern.compile("\\b" + Pattern.quote(identifier) + "\\b").matcher(body).find()) {
                    inert.add(new Param(fileName, toolPath, paramName, identifier));
                }
            }
        }
        return inert;
    }

    /**
     * A comment or a string that names a parameter does not read it. {@code mask} on
     * {@code /search_byte_patterns} did nothing for as long as it existed, and this test
     * passed it because the body said {@code // Parse the pattern and mask} (#627).
     */
    public void testACommentOrStringIsNotARead() {
        String tool = """
            @McpTool(path = "/probe", description = "mask (hex")
            public Response probe(
                    @Param(value = "pattern", description = "bytes") String pattern,
                    @Param(value = "mask", description = "mask") String mask) {
                %s
                return find(pattern);
            }
            """;
        for (String mention : List.of("// Parse the pattern and mask", "/* mask } */",
                "log(\"no mask {\");", "log('\"'); // mask")) {
            List<Param> inert = inertParamsIn("Probe.java", tool.formatted(mention));
            assertEquals(mention, List.of("/probe#mask"), inert.stream().map(Param::key).toList());
        }
        assertEquals("a real read counts", List.of(),
            inertParamsIn("Probe.java", tool.formatted("apply(mask); // the mask")));
    }

    /** The parser took {@code @SuppressWarnings("unchecked")} for the signature and saw no parameters. */
    public void testAnAnnotationAfterMcpToolDoesNotHideTheParameters() {
        for (String annotation : List.of("@SuppressWarnings(\"unchecked\")", "@Deprecated")) {
            String tool = """
                @McpTool(path = "/probe")
                %s
                public Response probe(@Param(value = "mask") String mask) {
                    return find();
                }
                """.formatted(annotation);
            assertEquals(annotation, List.of("/probe#mask"),
                inertParamsIn("Probe.java", tool).stream().map(Param::key).toList());
        }
    }

    /** {@code "first '('"} in a description on {@code /set_function_prototype} hid that whole tool. */
    public void testAnUnbalancedParenthesisInADescriptionDoesNotHideTheParameters() {
        String tool = """
            @McpTool(path = "/probe")
            public Response probe(@Param(value = "mask", description = "before the first '('") String mask) {
                return find();
            }
            """;
        assertEquals(List.of("/probe#mask"),
            inertParamsIn("Probe.java", tool).stream().map(Param::key).toList());
    }

    /** Whatever stands between {@code @Param} and the name, the parameter is still checked. */
    public void testEveryFormOfDeclarationIsChecked() {
        for (String type : List.of("String", "final String", "String...", "String[]", "Map<String, Object>",
                "@Nullable String", "@Deprecated final String", "final @Size(max = 4) String")) {
            String tool = """
                @McpTool(path = "/probe")
                public Response probe(@Param(value = "mask") %s mask, @Param(value = "last") int last) {
                    return find(last);
                }
                """.formatted(type);
            assertEquals(type, List.of("/probe#mask"),
                inertParamsIn("Probe.java", tool).stream().map(Param::key).toList());
        }
    }

    /** A tool the scan cannot read must fail the test; skipping it would report it as clean. */
    public void testAToolTheScanCannotReadFails() {
        Map<String, String> unreadable = new LinkedHashMap<>();
        unreadable.put("the annotation is not closed", "@McpTool(path = \"/probe\"");
        unreadable.put("no method signature follows it", "@McpTool(path = \"/probe\") int field;");
        unreadable.put("the signature is not closed", "@McpTool(path = \"/probe\") R probe(int a");
        unreadable.put("no method body follows it",
            "@McpTool(path = \"/probe\") R probe(int a); R other() { return a; }");
        unreadable.put("the body is not closed", "@McpTool(path = \"/probe\") R probe(int a) { return a;");
        unreadable.put("cannot read the declaration",
            "@McpTool(path = \"/probe\") R probe(@Param(value = \"a\") int a = 1) { return a; }");
        unreadable.forEach((reason, src) -> {
            String message = null;
            try {
                inertParamsIn("Probe.java", "/* a\n   b */\n" + src);
            } catch (AssertionFailedError expected) {
                message = expected.getMessage();
            }
            assertNotNull("not reported: " + reason, message);
            assertTrue(message, message.startsWith("Probe.java:3: ") && message.contains(reason));
        });
    }

    /**
     * No {@code @McpTool} parameter may be declared and then never read, unless
     * it is a named, justified entry in {@link #KNOWN_INERT}.
     *
     * @throws IOException if a source file cannot be read
     */
    public void testNoUndeclaredDeadParameters() throws IOException {
        List<String> unexpected = new ArrayList<>();
        for (Param p : findInertParams()) {
            if (!KNOWN_INERT.containsKey(p.key())) {
                unexpected.add(p.toString());
            }
        }

        assertTrue(
            "These parameters are advertised in /mcp/schema but never read by the method that "
                + "declares them. A model will set them and then reason about a result it believes "
                + "it configured. Wire each one up, or remove it from the signature (and regenerate "
                + "tests/endpoints.json plus the README API reference). If it must stay inert, add it "
                + "to DeadParameterTest.KNOWN_INERT with the reason:\n  "
                + String.join("\n  ", unexpected),
            unexpected.isEmpty());
    }

    /**
     * A {@link #KNOWN_INERT} entry must still be inert. When one is finally
     * wired up, its entry has to go -- otherwise the allowlist quietly grants
     * a permanent exemption to a parameter that no longer needs one, and the
     * next parameter to go dead on that endpoint inherits the pass.
     *
     * @throws IOException if a source file cannot be read
     */
    public void testKnownInertListHasNoStaleEntries() throws IOException {
        Set<String> stillInert = new LinkedHashSet<>();
        for (Param p : findInertParams()) {
            stillInert.add(p.key());
        }

        List<String> stale = new ArrayList<>();
        for (String key : KNOWN_INERT.keySet()) {
            if (!stillInert.contains(key)) stale.add(key);
        }

        assertTrue(
            "These parameters are listed in DeadParameterTest.KNOWN_INERT but are now read by their "
                + "method -- someone wired them up. Delete the entries so the allowlist keeps "
                + "describing reality:\n  " + String.join("\n  ", stale),
            stale.isEmpty());
    }

    /**
     * The three parameters wired up on 2026-08-30 must stay wired. Each was
     * live in the schema for years while doing nothing, so a regression here is
     * silent by nature -- callers keep setting the flag and keep getting the
     * old behaviour.
     *
     * @throws IOException if a source file cannot be read
     */
    public void testParametersWiredUpStayWired() throws IOException {
        Set<String> inert = new LinkedHashSet<>();
        for (Param p : findInertParams()) {
            inert.add(p.key());
        }

        for (String key : List.of(
                "/run_ghidra_script#capture_output",
                "/rename_variables#force_individual")) {
            assertFalse(
                key + " has gone inert again. It was wired up specifically because advertising a "
                    + "switch that does nothing misleads every caller that sets it.",
                inert.contains(key));
        }
    }

    /**
     * Parameters removed on 2026-08-30 must not come back. Each promised
     * behaviour that does not exist anywhere in the codebase, so a
     * well-meaning re-add would restore the original misleading schema rather
     * than the behaviour.
     *
     * @throws IOException if a source file cannot be read
     */
    public void testRemovedParametersAreNotReintroduced() throws IOException {
        Map<String, String> banned = new LinkedHashMap<>();
        banned.put("include_assembly_patterns",
            "/analyze_data_region does no assembly analysis. Use /get_assembly_context.");
        banned.put("analyze_loop_bounds",
            "/detect_array_bounds does a fixed xref scan; there is no loop-bound analysis to toggle.");
        banned.put("analyze_indexing",
            "/detect_array_bounds does a fixed xref scan; there is no indexing analysis to toggle.");
        banned.put("include_patterns",
            "/get_assembly_context always reports detected patterns; it was a required parameter "
                + "that did nothing.");

        List<Path> files;
        try (Stream<Path> walk = Files.walk(SRC)) {
            files = walk.filter(p -> p.toString().endsWith(".java")).sorted().toList();
        }

        List<String> found = new ArrayList<>();
        for (Path file : files) {
            String src = ProjectSource.read(file);
            for (Map.Entry<String, String> e : banned.entrySet()) {
                if (src.contains("@Param(value = \"" + e.getKey() + "\"")) {
                    found.add(file.getFileName() + ": " + e.getKey() + " -- " + e.getValue());
                }
            }
        }

        assertTrue(
            "These parameters were removed because nothing implemented them. Re-adding the "
                + "declaration without the behaviour restores the original bug:\n  "
                + String.join("\n  ", found),
            found.isEmpty());
    }

    /**
     * The removed parameters must also be gone from {@code tests/endpoints.json}.
     *
     * <p>This is a separate check because the catalog cannot heal itself.
     * {@code RegenerateEndpointsJson} merges scanner params with catalog params
     * as an ordered-set union, deliberately -- that is how hand-registered
     * route extras survive. The side effect is that removing a {@code @Param}
     * never removes it from the catalog: regenerating after this change kept
     * all six names and merely moved them to the end of their arrays. So the
     * catalog was edited by hand, and the entries would come back unnoticed if
     * anyone restored them, since {@code EndpointsJsonParityTest} only checks
     * that scanned params are a subset of catalog params and says nothing about
     * catalog-only extras.
     *
     * <p>It matters beyond tidiness: the catalog feeds the README API reference
     * and is the repo's authoritative snapshot of the tool surface, so a stale
     * entry re-documents a parameter that no longer exists.
     *
     * @throws IOException if the catalog cannot be read
     */
    public void testRemovedParametersAreGoneFromTheCatalog() throws IOException {
        String json = ProjectSource.readProjectFile("tests/endpoints.json");

        Map<String, String> banned = new LinkedHashMap<>();
        banned.put("include_assembly_patterns", "/analyze_data_region");
        banned.put("analyze_loop_bounds", "/detect_array_bounds");
        banned.put("analyze_indexing", "/detect_array_bounds");
        banned.put("include_patterns", "/get_assembly_context");

        List<String> found = new ArrayList<>();
        for (Map.Entry<String, String> e : banned.entrySet()) {
            if (json.contains("\"" + e.getKey() + "\"")) {
                found.add(e.getKey() + " (was on " + e.getValue() + ")");
            }
        }

        assertTrue(
            "tests/endpoints.json still lists parameters that no longer exist in any @McpTool "
                + "signature. RegenerateEndpointsJson will not drop them for you -- its params merge "
                + "is a union that preserves catalog-only names on purpose. Remove them by hand and "
                + "re-run tools.gen_readme_api_reference:\n  " + String.join("\n  ", found),
            found.isEmpty());
    }

    /**
     * {@code /server/connect} takes no parameters. The GUI's connection is its open
     * project, and headless connects with the host and port {@code GhidraServerManager}
     * read from the environment at construction -- both {@code final} fields, set before
     * any request arrives. (That {@code add} honours {@code keep_checked_out} is
     * behavioural now, in {@code ProjectVersionControlTest}.)
     */
    public void testServerConnectAdvertisesNoParameters() {
        com.xebyte.core.AnnotationScanner scanner = new com.xebyte.core.AnnotationScanner(
            ServiceFactory.stubProvider(), ServiceFactory.buildAllServices());
        for (com.xebyte.core.AnnotationScanner.ToolDescriptor d : scanner.getDescriptors()) {
            if (d.path().equals("/server/connect")) {
                assertTrue("/server/connect advertises parameters, but neither session reads a "
                        + "per-request host or port: " + d.params(), d.params().isEmpty());
                return;
            }
        }
        fail("/server/connect is not registered");
    }
}
