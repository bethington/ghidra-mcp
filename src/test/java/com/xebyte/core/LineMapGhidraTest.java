package com.xebyte.core;

import ghidra.GhidraApplicationLayout;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * {@code fields=line_map} on {@code /get_functions} (#651): which addresses each line of
 * {@code decompiled_code} covers, so a UI can put an addressed Ghidra comment on a line.
 *
 * <p>The function has an {@code if}/{@code else}, so the C has lines with no instruction of
 * their own ({@code {}, {@code }}), and an EOL comment, which the bundle's decompiler
 * renders as a {@code //} line above the statement it annotates. The comment token carries
 * the address it is attached to; the comment line must still map to nothing, or a UI would
 * place a second comment on the first one.
 */
public class LineMapGhidraTest {

    private static final String BODY_MIN = "00001000";
    private static final String BODY_MAX = "00001013";

    private ProgramBuilder builder;
    private ProgramDB program;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
            installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                configuration);
        }
    }

    @Before
    public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("line-map", ProgramBuilder._X86);
        program = builder.getProgram();
        builder.createMemory(".text", "0x1000", 0x100);
        // 1000 MOV EAX,[ESP+4]   1004 TEST EAX,EAX   1006 JZ 100e
        // 1008 MOV EAX,1         100d RET
        // 100e MOV EAX,2         1013 RET
        builder.setBytes("0x1000",
            "8b 44 24 04 85 c0 74 06 b8 01 00 00 00 c3 b8 02 00 00 00 c3");
        builder.withTransaction(() -> {
            new DisassembleCommand(builder.addr("0x1000"),
                new AddressSet(builder.addr("0x1000"), builder.addr("0x1013")), true)
                .applyTo(program, TaskMonitor.DUMMY);
            program.getListing().setComment(builder.addr("0x1008"), CodeUnit.EOL_COMMENT,
                "nonzero takes this branch");
        });
        builder.createFunction("0x1000");
    }

    @After
    public void tearDown() {
        if (builder != null) {
            builder.dispose();
        }
    }

    private Function func() {
        return program.getFunctionManager().getFunctionAt(builder.addr("0x1000"));
    }

    /** The bundle, decompiled the way /get_functions decompiles it. */
    private Map<String, Object> facts(Set<String> fields) {
        return FunctionFacts.build(program, func(),
            new FunctionFacts.Options(fields, false, 0, 3, false), f -> {
                DecompInterface d = ServiceUtils.createConfiguredDecompiler(program,
                    FunctionFacts::configureDecompiler);
                try {
                    return d.decompileFunction(f, 30, TaskMonitor.DUMMY);
                } finally {
                    d.dispose();
                }
            });
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> lineMap(Map<String, Object> facts) {
        return (List<Map<String, Object>>) facts.get("line_map");
    }

    @SuppressWarnings("unchecked")
    private static List<String> addresses(Map<String, Object> entry) {
        return (List<String>) entry.get("addresses");
    }

    /** decompiled_code split into its lines, line_number 1 first. */
    private static String[] codeLines(Map<String, Object> facts) {
        return String.valueOf(facts.get("decompiled_code")).split("\n", -1);
    }

    @Test
    public void lineNumbersAreTheLinesOfDecompiledCode() {
        Map<String, Object> facts = facts(Set.of("decompiled_code", "line_map"));
        List<Map<String, Object>> map = lineMap(facts);
        String[] code = codeLines(facts);
        assertNotNull("line_map missing: " + facts.keySet(), map);
        assertFalse("empty line_map", map.isEmpty());

        // One entry per line, numbered from 1 with no gap, so line_number indexes the text.
        for (int i = 0; i < map.size(); i++) {
            assertEquals("entry " + i + " of " + map, i + 1,
                ((Number) map.get(i).get("line_number")).intValue());
        }
        // getC() may end with a newline, which leaves one empty string after the split.
        int textLines = code[code.length - 1].isEmpty() ? code.length - 1 : code.length;
        assertEquals("line_map must cover exactly the lines of decompiled_code:\n"
            + facts.get("decompiled_code") + "\n" + map, textLines, map.size());

        for (Map<String, Object> entry : map) {
            int n = ((Number) entry.get("line_number")).intValue();
            String text = code[n - 1].strip();
            boolean structural = text.isEmpty() || text.equals("{") || text.equals("}")
                || text.startsWith("//");
            if (entry.get("address") != null) {
                assertFalse("line " + n + " '" + text + "' has no code yet maps to "
                    + entry.get("address"), structural);
            }
            if (structural) {
                assertNull("line " + n + " '" + text + "' must map to nothing", entry.get("address"));
                assertEquals("line " + n + " '" + text + "'", List.of(), addresses(entry));
            }
        }
    }

    @Test
    public void eachLineCarriesItsLowestAddressAndEveryAddressOnIt() {
        List<Map<String, Object>> map = lineMap(facts(Set.of("line_map")));
        int mapped = 0;
        for (Map<String, Object> entry : map) {
            List<String> addrs = addresses(entry);
            if (entry.get("address") == null) {
                assertTrue(entry.toString(), addrs.isEmpty());
                continue;
            }
            mapped++;
            assertEquals("address is the lowest of the line's addresses: " + entry,
                addrs.get(0), entry.get("address"));
            List<String> sorted = new ArrayList<>(addrs);
            java.util.Collections.sort(sorted);
            assertEquals("addresses sorted: " + entry, sorted, addrs);
            assertEquals("addresses distinct: " + entry, Set.copyOf(addrs).size(), addrs.size());
            for (String a : addrs) {
                assertTrue(a + " outside the function body: " + entry,
                    a.compareTo(BODY_MIN) >= 0 && a.compareTo(BODY_MAX) <= 0);
            }
        }
        assertTrue("no line mapped to any address: " + map, mapped >= 3);
    }

    @Test
    public void bothBranchesAndTheConditionMapToTheirInstructions() {
        Map<String, Object> facts = facts(Set.of("decompiled_code", "line_map"));
        String[] code = codeLines(facts);
        String body = String.valueOf(facts.get("decompiled_code"));
        String condition = null;
        String taken = null;
        String fallThrough = null;
        for (Map<String, Object> entry : lineMap(facts)) {
            List<String> addrs = addresses(entry);
            String text = code[((Number) entry.get("line_number")).intValue() - 1];
            if (addrs.contains("00001006")) condition = text;
            if (addrs.contains("00001008")) taken = text;
            if (addrs.contains("0000100e")) fallThrough = text;
        }
        assertNotNull("no line holds the JZ at 1006:\n" + body, condition);
        assertTrue("the JZ belongs on the if line, got '" + condition + "':\n" + body,
            condition.contains("if"));
        assertNotNull("no line holds MOV EAX,1 at 1008:\n" + body, taken);
        assertTrue("1008 loads the 1: '" + taken + "'\n" + body, taken.contains("1"));
        assertNotNull("no line holds MOV EAX,2 at 100e:\n" + body, fallThrough);
        assertTrue("100e loads the 2: '" + fallThrough + "'\n" + body, fallThrough.contains("2"));
    }

    @Test
    public void theRenderedCommentLineMapsToNothingAndTheStatementUnderItDoes() {
        Map<String, Object> facts = facts(Set.of("decompiled_code", "line_map"));
        String[] code = codeLines(facts);
        List<Map<String, Object>> map = lineMap(facts);
        int commentLine = -1;
        for (int i = 0; i < code.length; i++) {
            if (code[i].contains("nonzero takes this branch")) commentLine = i + 1;
        }
        assertTrue("the EOL comment is not rendered:\n" + facts.get("decompiled_code"),
            commentLine > 0);
        Map<String, Object> comment = map.get(commentLine - 1);
        assertNull("a comment line maps to nothing even though its token carries 1008: " + comment,
            comment.get("address"));
        boolean statementHas1008 = false;
        for (int n = commentLine + 1; n <= map.size() && !statementHas1008; n++) {
            statementHas1008 = addresses(map.get(n - 1)).contains("00001008");
        }
        assertTrue("the statement after the comment holds 1008: " + map, statementHas1008);
    }

    @Test
    public void askingForLineMapAloneDecompilesAndStampsTheLanguage() {
        Map<String, Object> facts = facts(Set.of("line_map"));
        assertNotNull("line_map alone came back empty: " + facts, facts.get("line_map"));
        assertFalse("decompiled_code was not asked for: " + facts.keySet(),
            facts.containsKey("decompiled_code"));
        assertEquals("a line map is only right for the variant it was decompiled under",
            program.getLanguageID().getIdAsString(), facts.get("language_id"));
        assertTrue(facts.containsKey("variant"));
        assertEquals(Boolean.TRUE, ((Map<?, ?>) facts.get("revision")).get("decompiled"));
    }

    @Test
    public void theFullBundleDoesNotCarryALineMap() {
        Map<String, Object> facts = facts(null);
        assertNotNull(facts.get("decompiled_code"));
        assertFalse("line_map is opt-in: the default bundle must not grow by a line per line",
            facts.containsKey("line_map"));
    }

    @Test
    public void aFailedDecompileSaysSoInsteadOfAnEmptyMap() {
        Map<String, Object> facts = FunctionFacts.build(program, func(),
            new FunctionFacts.Options(Set.of("line_map"), false, 0, 3, false), f -> null);
        assertTrue("line_map key present", facts.containsKey("line_map"));
        assertNull(facts.get("line_map"));
        assertEquals(Boolean.TRUE, facts.get("decompile_failed"));
        assertNotNull(facts.get("decompile_error"));
    }
}
