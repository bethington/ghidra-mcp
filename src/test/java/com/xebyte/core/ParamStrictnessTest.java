package com.xebyte.core;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Integers bind exactly, object arrays hold only objects, and a parameter the tool does not
 * have is refused; none silently becomes a different value.
 */
public class ParamStrictnessTest {

    private static final String LIMIT_PATH = "/probe_limit";
    private static final String ITEMS_PATH = "/probe_items";
    private static final String WRITE_PATH = "/probe_write";
    private static final int DEFAULT_LIMIT = 100;

    public static class Probe {
        @McpTool(path = LIMIT_PATH, description = "probe", category = "listing", access = ToolAccess.READ_ONLY)
        public Response limit(
                @Param(value = "limit", defaultValue = "100") int limit,
                @Param(value = "required") int required) {
            return Response.ok(JsonHelper.mapOf("limit", limit, "required", required));
        }

        @McpTool(path = ITEMS_PATH, method = "POST", description = "probe", category = "listing", access = ToolAccess.READ_ONLY)
        public Response items(
                @Param(value = "items", source = ParamSource.BODY, defaultValue = "[]") List<Map<String, String>> items) {
            return Response.ok(JsonHelper.mapOf("count", items.size()));
        }
    }

    public static class WriteProbe {
        int calls;

        @McpTool(path = WRITE_PATH, method = "POST", description = "probe", category = "listing", access = ToolAccess.WRITE)
        public Response write(
                @Param(value = "category_path", source = ParamSource.BODY, aliases = {"category"},
                    defaultValue = "") String categoryPath,
                @Param(value = "program", defaultValue = "") String program) {
            calls++;
            return Response.ok(JsonHelper.mapOf("category_path", categoryPath));
        }
    }

    private static Response write(WriteProbe probe, Map<String, String> query, Map<String, Object> body)
            throws Exception {
        return new AnnotationScanner(probe).getEndpoints().get(0).handler().handle(query, body);
    }

    private static Response call(String path, Map<String, String> query, Map<String, Object> body) throws Exception {
        EndpointDef endpoint = new AnnotationScanner(new Probe()).getEndpoints().stream()
            .filter(e -> e.path().equals(path)).findFirst().orElseThrow();
        return endpoint.handler().handle(query, body);
    }

    @Test
    public void anEmptyQueryValueFallsBackToTheDefault() throws Exception {
        Response response = call(LIMIT_PATH, Map.of("limit", "", "required", "1"), Map.of());

        assertTrue(response.toJson(), response instanceof Response.Ok);
        assertTrue(response.toJson(), response.toJson().contains("\"limit\":" + DEFAULT_LIMIT));
    }

    @Test
    public void aFractionalValueIsRejected() throws Exception {
        Response response = call(LIMIT_PATH, Map.of("limit", "1.5", "required", "1"), Map.of());

        assertTrue(response.toJson(), response instanceof Response.Err);
    }

    @Test
    public void anOutOfRangeValueIsRejected() throws Exception {
        Response response = call(LIMIT_PATH, Map.of("limit", "4294967296", "required", "1"), Map.of());

        assertTrue(response.toJson(), response instanceof Response.Err);
    }

    @Test
    public void aMissingRequiredIntegerIsRejected() throws Exception {
        Response response = call(LIMIT_PATH, Map.of(), Map.of());

        assertTrue(response.toJson(), response instanceof Response.Err);
    }

    @Test
    public void anObjectArrayEntryThatIsNotAnObjectIsRejected() throws Exception {
        List<Object> items = Arrays.asList(Map.of("a", "b"), 42);

        Response response = call(ITEMS_PATH, Map.of(), Map.of("items", items));

        assertTrue(response.toJson(), response instanceof Response.Err);
        assertTrue(response.toJson(), response.toJson().contains("Item 1"));
    }

    /** It was ignored, so the call reported success for something the caller never asked for (#721). */
    @Test
    public void anUnknownParameterIsRefusedBeforeTheToolRuns() throws Exception {
        for (boolean inBody : new boolean[] {true, false}) {
            WriteProbe probe = new WriteProbe();

            Response response = inBody
                ? write(probe, Map.of(), Map.of("folder", "/net"))
                : write(probe, Map.of("folder", "/net"), Map.of());

            assertTrue(response.toJson(), response instanceof Response.Err);
            assertTrue(response.toJson(), response.toJson().contains("folder"));
            assertTrue("names the valid ones: " + response.toJson(), response.toJson().contains("category_path"));
            assertEquals("the tool must not run", 0, probe.calls);
        }
    }

    @Test
    public void aliasesAndEitherSourceAreStillKnown() throws Exception {
        WriteProbe probe = new WriteProbe();

        Response response = write(probe, Map.of("category_path", "/net"), Map.of("program", "a.dll"));
        assertTrue(response.toJson(), response instanceof Response.Ok);
        response = write(probe, Map.of(), Map.of("category", "/net"));
        assertTrue(response.toJson(), response.toJson().contains("/net"));
    }

    public static class OpenProjectProbe {
        @McpTool(path = "/open_project", method = "POST", description = "probe", category = "headless", access = ToolAccess.WRITE)
        public Response open(@Param(value = "path", source = ParamSource.BODY) String path) {
            return Response.ok(JsonHelper.mapOf("path", path));
        }
    }

    /** ManualToolDescriptors tells callers the headless server ignores these two. */
    @Test
    public void openProjectStillIgnoresItsDocumentedGuiOnlyParameters() throws Exception {
        Response response = new AnnotationScanner(new OpenProjectProbe()).getEndpoints().get(0).handler()
            .handle(Map.of(), Map.of("path", "/p", "headless", true, "program", "a.dll"));

        assertTrue(response.toJson(), response instanceof Response.Ok);
    }

    /** The scanner gives every POST tool a dry_run; a GET has none, so asking for one is refused. */
    @Test
    public void dryRunIsKnownToPostToolsOnly() throws Exception {
        assertTrue(write(new WriteProbe(), Map.of("dry_run", "false"), Map.of()) instanceof Response.Ok);
        assertTrue(call(LIMIT_PATH, Map.of("required", "1", "dry_run", "true"), Map.of()) instanceof Response.Err);
    }
}
