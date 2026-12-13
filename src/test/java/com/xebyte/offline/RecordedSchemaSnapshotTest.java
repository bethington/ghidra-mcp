package com.xebyte.offline;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import junit.framework.TestCase;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The recorded {@code /mcp/schema} must be what the GUI server publishes, for every tool.
 *
 * <p>The offline fake server, the integration call-contract check and the bridge's schema tests
 * all validate against the recording, so a stale entry makes them check a contract the server no
 * longer has. On failure this writes the current schema to {@code build/mcp_schema.snap}; copy it
 * over the recording to accept the change.
 */
public class RecordedSchemaSnapshotTest extends TestCase {

    private static final String SNAPSHOT = "tests/conformance/snapshots/mcp_schema.snap";
    private static final Gson PRETTY =
        new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().serializeNulls().create();

    public void testRecordingMatchesTheProductionScanner() throws Exception {
        JsonObject published = JsonParser.parseString(
            ServiceFactory.buildGuiScanner().generateSchema()).getAsJsonObject();
        Path snapshot = ProjectSource.path(SNAPSHOT);
        String recorded = Files.readString(snapshot, StandardCharsets.UTF_8);
        // Stored CRLF (-text in .gitattributes). Comparing text, not parsed JSON, also rejects a
        // re-recording in LF, which turns a one-tool change into a whole-file diff.
        String expected = PRETTY.toJson(sortKeys(published)).replace("\n", "\r\n");
        if (expected.equals(recorded)) {
            return;
        }

        Path rewritten = ProjectSource.path("build", "mcp_schema.snap");
        Files.createDirectories(rewritten.getParent());
        Files.writeString(rewritten, expected, StandardCharsets.UTF_8);

        List<String> drift = drift(toolsByPath(published),
            toolsByPath(JsonParser.parseString(recorded).getAsJsonObject()));
        fail(SNAPSHOT + " is not what the GUI server publishes: "
            + (drift.isEmpty() ? "same tools, different formatting or line endings" : drift)
            + ". If the change is intended, copy " + rewritten + " over it.");
    }

    private static List<String> drift(Map<String, JsonObject> published,
            Map<String, JsonObject> recorded) {
        TreeSet<String> paths = new TreeSet<>(published.keySet());
        paths.addAll(recorded.keySet());
        List<String> drift = new ArrayList<>();
        for (String path : paths) {
            if (!recorded.containsKey(path)) {
                drift.add(path + " (not recorded)");
            } else if (!published.containsKey(path)) {
                drift.add(path + " (no longer published)");
            } else if (!published.get(path).equals(recorded.get(path))) {
                drift.add(path + " (changed)");
            }
        }
        return drift;
    }

    private static Map<String, JsonObject> toolsByPath(JsonObject schema) {
        Map<String, JsonObject> tools = new TreeMap<>();
        for (JsonElement element : schema.getAsJsonArray("tools")) {
            JsonObject tool = element.getAsJsonObject();
            String path = tool.get("path").getAsString();
            assertNull("Duplicate schema path: " + path, tools.put(path, tool));
        }
        return tools;
    }

    private static JsonElement sortKeys(JsonElement element) {
        if (element.isJsonObject()) {
            JsonObject sorted = new JsonObject();
            for (String key : new TreeSet<>(element.getAsJsonObject().keySet())) {
                sorted.add(key, sortKeys(element.getAsJsonObject().get(key)));
            }
            return sorted;
        }
        if (element.isJsonArray()) {
            JsonArray sorted = new JsonArray();
            element.getAsJsonArray().forEach(item -> sorted.add(sortKeys(item)));
            return sorted;
        }
        return element;
    }
}
