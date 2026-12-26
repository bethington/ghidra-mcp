package com.xebyte.core.tree;

import com.xebyte.core.AddressKeys;
import com.xebyte.core.FunctionFacts;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * One function's block in a tree file, rendered from
 * {@link com.xebyte.core.FunctionFacts} — the same map {@code /get_functions} returns — so the
 * tree and the bundle show the same fields with the same content.
 *
 * <p>Every header line is {@code // key: value}, one fact per line, so each greps on its
 * own ({@code grep '// callers:.*Foo'}, {@code grep '// refs:.*0x40020000'}). List fields
 * repeat their key once per item. The header ends at {@link #HEADER_END}; everything after
 * it is the decompiler's C, which can itself contain {@code //} comment lines.
 *
 * <p>{@link #parse} reads a block back into the facts map's keys and shapes; the parity test
 * holds the two directions together.
 */
public final class FunctionBlock {

    /** Last header line. The body starts on the next line. */
    public static final String HEADER_END = "// ----";

    /** Prefix for a block body when the decompiler fails for that function. */
    private static final String FAILED_MARKER_PREFIX = "// DECOMPILATION FAILED: ";

    private FunctionBlock() {
    }

    public static String renderFailedBody(String reason) {
        String safe = reason == null || reason.isBlank() ? "unknown" : reason.trim();
        return FAILED_MARKER_PREFIX + safe + "\n";
    }

    /** Drop {@code // dts:} lines; trailing newlines stay (callers that want strip apply it). */
    public static String withoutDts(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (String line : text.split("\n", -1)) {
            if (!line.startsWith("// dts: ")) {
                sb.append(line).append('\n');
            }
        }
        return sb.toString();
    }

    public static String functionResourceUri(String programName, String addressHex) {
        return "ghidra://function/"
                + encodeUriSegment(programName)
                + "/"
                + addressHex;
    }

    /**
     * Percent-encode a URI path segment the way the bridge's
     * {@code quote(s, safe='')} does — every byte outside unreserved is escaped.
     */
    public static String encodeUriSegment(String raw) {
        if (raw == null || raw.isEmpty()) {
            return raw == null ? "" : raw;
        }
        StringBuilder out = new StringBuilder(raw.length() + 8);
        byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            int c = b & 0xff;
            if (isUnreserved(c)) {
                out.append((char) c);
            } else {
                out.append('%');
                out.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xf, 16)));
                out.append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return out.toString();
    }

    private static boolean isUnreserved(int c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
    }

    /** The program modification number each pooled decompiler last decompiled at. */
    private static final Map<DecompInterface, Long> SEEN_AT =
            Collections.synchronizedMap(new WeakHashMap<>());

    /** Where the block sits in the tree; not a fact about the function. */
    public record Placement(CompartmentRef compartment, java.time.Instant dts, String uri) {
    }

    /**
     * What a block holds in the tree: every {@code /get_functions} field except
     * {@code call_context} (a decompile per caller, and each caller's own block is in the tree)
     * and {@code disassembly} and {@code line_map} (opt-in on both surfaces).
     */
    public static final FunctionFacts.Options TREE_FIELDS =
            new FunctionFacts.Options(null, false, 0, 3, false);

    /** A rendered block, and whether the decompiler produced code for it. */
    public record Built(String text, boolean failed) {
    }

    /**
     * Decompile {@code func} with the tree's pooled decompiler and render its block. The
     * facts come from the same builder {@code /get_functions} uses, configured the same way
     * ({@link FunctionFacts#configureDecompiler} on {@code decomp}).
     */
    public static Built build(Function func, DecompInterface decomp, int timeoutSeconds,
            TaskMonitor monitor, CompartmentRef part, String programName) {
        Map<String, Object> facts = FunctionFacts.build(func.getProgram(), func, TREE_FIELDS, f -> {
            try {
                return decompileCurrent(decomp, f, timeoutSeconds, monitor);
            } catch (Exception e) {
                return null;
            }
        });
        boolean failed = Boolean.TRUE.equals(facts.get("decompile_failed"))
                || facts.get("decompiled_code") == null;
        String body = failed
                ? renderFailedBody(String.valueOf(facts.getOrDefault("decompile_error", "no output")))
                : String.valueOf(facts.get("decompiled_code"));
        String addressHex = AddressKeys.of(func);
        Placement where = new Placement(part, Instant.now(),
                functionResourceUri(programName, addressHex));
        return new Built(render(facts, body, where), failed);
    }

    /**
     * Decompile with a decompiler that outlives one call. The decompile process caches the
     * function and symbol data it reads and never re-reads it, so after any program change a
     * reused decompiler can render a callee's old name or prototype. Flush when the program has
     * changed since this decompiler last ran, and only then: within an unchanged program the
     * cache is what makes a sweep's later functions cheap.
     */
    public static DecompileResults decompileCurrent(DecompInterface decomp, Function func,
            int timeoutSeconds, TaskMonitor monitor) {
        long mod = func.getProgram().getModificationNumber();
        Long seen = SEEN_AT.put(decomp, mod);
        if (seen != null && seen != mod) {
            decomp.flushCache();
        }
        return decomp.decompileFunction(func, timeoutSeconds, monitor);
    }

    /**
     * Header plus body. {@code body} is the C, or the failure marker when there is none. The
     * {@code // fp:} line is {@link #fingerprint} of the rest, computed here so it always
     * describes the block it sits in.
     */
    public static String render(Map<String, Object> facts, String body, Placement where) {
        return withFingerprint(renderWithFp(facts, body, where, ""));
    }

    /**
     * A short hash of the block as written, without the lines that change on every render
     * ({@code dts}) and without the {@code fp} line itself. A full reconcile
     * rebuilds a block whose text no longer matches its {@code fp}: one edited by hand, cut
     * short, or patched without its fingerprint, which the program's inputs alone cannot
     * reveal.
     */
    public static String fingerprint(String block) {
        StringBuilder sb = new StringBuilder(block.length());
        for (String line : block.split("\n", -1)) {
            if (line.startsWith("// dts: ") || line.startsWith("// fp: ")) {
                continue;
            }
            sb.append(line).append('\n');
        }
        return InputFingerprint.shortHash(sb.toString().strip(), 6);
    }

    /** {@code block} with its {@code fp} line set to {@link #fingerprint} of the rest. */
    public static String withFingerprint(String block) {
        String fp = fingerprint(block);
        StringBuilder sb = new StringBuilder(block.length() + 16);
        boolean done = false;
        for (String line : block.split("\n", -1)) {
            if (!done && line.startsWith("// fp: ")) {
                line = "// fp: " + fp;
                done = true;
            }
            sb.append(line).append('\n');
        }
        sb.setLength(sb.length() - 1);
        return sb.toString();
    }

    /**
     * Whether {@code block}'s text still matches its {@code fp} line. A block that still
     * carries a {@code // mod:} stamp was written by an earlier build (the modification number
     * starts over on every open, so the stamp was dropped) and is rebuilt, so an old tree
     * ends up as a fresh sweep writes it.
     */
    public static boolean intact(String block) {
        for (String line : block.split("\n", -1)) {
            if (line.equals(HEADER_END)) {
                break;
            }
            if (line.startsWith("// mod: ")) {
                return false;
            }
            if (line.startsWith("// fp: ")) {
                return line.substring("// fp: ".length()).strip().equals(fingerprint(block));
            }
        }
        return false;
    }

    private static String renderWithFp(Map<String, Object> facts, String body, Placement where, String fp) {
        StringBuilder sb = new StringBuilder();
        line(sb, "fn", str(facts.get("name")) + " @ " + str(facts.get("entry_point"))
                + " size=" + str(facts.get("size")));
        line(sb, "signature", facts.get("signature"));
        line(sb, "classification", facts.get("classification"));
        if (facts.containsKey("return_type")) {
            line(sb, "return_type", str(facts.get("return_type"))
                    + (Boolean.FALSE.equals(facts.get("return_type_resolved")) ? " (unresolved)" : ""));
        }
        line(sb, "body", str(facts.get("body_start")) + ".." + str(facts.get("body_end")));
        line(sb, "tags", joinOrNone(list(facts.get("tags"))));
        if (facts.get("plate_comment") != null) {
            line(sb, "plate", oneLine(facts.get("plate_comment")));
        }
        for (Object issue : list(facts.get("plate_comment_issues"))) {
            line(sb, "plate_issue", issue);
        }
        line(sb, "calls", neighbours(facts, "callees", "callee_count"));
        line(sb, "callers", neighbours(facts, "callers", "caller_count"));
        if (!list(facts.get("refs")).isEmpty()) {
            line(sb, "refs", String.join(" ", strings(list(facts.get("refs")))));
        }
        for (Object o : list(facts.get("parameters"))) {
            Map<?, ?> p = (Map<?, ?>) o;
            line(sb, "param", "#" + str(p.get("ordinal")) + " " + str(p.get("type")) + " "
                    + str(p.get("name")) + " @" + str(p.get("storage"))
                    + (p.get("comment") != null ? " — " + oneLine(p.get("comment")) : ""));
        }
        for (Object o : list(facts.get("locals"))) {
            Map<?, ?> l = (Map<?, ?>) o;
            line(sb, "local", str(l.get("type")) + " " + str(l.get("name"))
                    + (l.get("storage") != null ? " @" + str(l.get("storage")) : "")
                    + (Boolean.TRUE.equals(l.get("is_phantom")) ? " [phantom]" : "")
                    + (Boolean.FALSE.equals(l.get("in_decompiled_code")) ? " [not in code]" : ""));
        }
        for (Object o : list(facts.get("decompiler_symbols"))) {
            Map<?, ?> symbol = (Map<?, ?>) o;
            line(sb, "decompiler_symbol", str(symbol.get("type")) + " " + str(symbol.get("name"))
                + " @" + str(symbol.get("storage")));
        }
        for (Object o : list(facts.get("labels"))) {
            Map<?, ?> l = (Map<?, ?>) o;
            line(sb, "label", offset(l.get("relative_offset")) + " " + str(l.get("name"))
                    + " (" + str(l.get("source")) + ")");
        }
        for (Object o : list(facts.get("comments"))) {
            Map<?, ?> c = (Map<?, ?>) o;
            line(sb, "comment", offset(c.get("relative_offset")) + " " + str(c.get("kind")) + " "
                    + oneLine(c.get("text")));
        }
        for (Object o : list(facts.get("xrefs"))) {
            Map<?, ?> x = (Map<?, ?>) o;
            line(sb, "xref", str(x.get("from")) + " " + str(x.get("type"))
                    + (x.get("from_function") != null ? " " + str(x.get("from_function")) : ""));
        }
        for (Object target : list(facts.get("jump_targets"))) {
            line(sb, "jump", target);
        }
        for (Object o : list(facts.get("call_context"))) {
            Map<?, ?> c = (Map<?, ?>) o;
            line(sb, "context", str(c.get("caller")) + " @ " + str(c.get("site_address")) + ": "
                    + oneLine(c.get("text")));
        }
        for (Object o : list(facts.get("disassembly"))) {
            Map<?, ?> d = (Map<?, ?>) o;
            line(sb, "disasm", str(d.get("address")) + " " + str(d.get("mnemonic"))
                    + (d.get("operands") != null && !str(d.get("operands")).isEmpty()
                            ? " " + str(d.get("operands")) : ""));
        }
        for (Object o : list(facts.get("line_map"))) {
            Map<?, ?> l = (Map<?, ?>) o;
            line(sb, "line", str(l.get("line_number")) + " "
                    + String.join(" ", strings(list(l.get("addresses")))));
        }
        if (Boolean.TRUE.equals(facts.get("decompile_failed"))) {
            line(sb, "decompile_error", oneLine(facts.get("decompile_error")));
        }
        CompartmentRef part = where.compartment();
        line(sb, "part", part.slug() + " " + part.method()
                + " conf=" + String.format(Locale.ROOT, "%.2f", part.confidence())
                + " evidence_backed=" + part.evidenceBacked());
        sb.append("// fp: ").append(fp).append('\n');
        line(sb, "dts", where.dts());
        line(sb, "uri", where.uri());
        line(sb, "see", "modules/" + part.slug() + "/README.md");
        sb.append(HEADER_END).append('\n');
        sb.append(body);
        if (!body.endsWith("\n")) {
            sb.append('\n');
        }
        return sb.toString();
    }

    /**
     * Callers or callees exactly as the facts carry them (sorted, capped), as
     * {@code name@address} so a grep for the name hits and the address disambiguates;
     * {@code +N more} when the facts were capped.
     */
    static String neighbours(Map<String, Object> facts, String key, String countKey) {
        List<Object> items = list(facts.get(key));
        if (items.isEmpty()) {
            return "(none)";
        }
        List<String> names = new ArrayList<>();
        for (Object o : items) {
            Map<?, ?> m = (Map<?, ?>) o;
            names.add(str(m.get("name")) + "@" + str(m.get("address")));
        }
        String joined = String.join(", ", names);
        Object count = facts.get(countKey);
        if (count instanceof Number n && n.intValue() > items.size()) {
            joined += " +" + (n.intValue() - items.size()) + " more";
        }
        return joined;
    }

    private static final FunctionFacts.Options NEIGHBOURS =
            new FunctionFacts.Options(java.util.Set.of("callers", "callees"), false, 0, 3, false);

    /**
     * The {@code // calls:} and {@code // callers:} values for {@code func} now, by the same
     * rule as a full block (no decompile needed). For patching neighbours' headers after a
     * rename or a new call.
     */
    public static String[] neighbourValues(Function func) {
        Map<String, Object> facts = FunctionFacts.build(func.getProgram(), func, NEIGHBOURS, f -> null);
        return new String[] {
            neighbours(facts, "callees", "callee_count"),
            neighbours(facts, "callers", "caller_count")
        };
    }

    /** Where the header ends: the index of the first body line, or -1 for an older block. */
    public static int bodyStart(String[] lines) {
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].equals(HEADER_END)) {
                return i + 1;
            }
        }
        return -1;
    }

    /**
     * The C under the header (everything after {@link #HEADER_END}).
     * Blocks written before the terminator existed end at the first non-comment line.
     */
    public static String body(String block) {
        if (block == null) {
            return "";
        }
        String[] lines = block.split("\n", -1);
        int idx = bodyStart(lines);
        if (idx < 0) {
            idx = 0;
            while (idx < lines.length && lines[idx].startsWith("// ")) {
                idx++;
            }
        }
        StringBuilder sb = new StringBuilder();
        for (; idx < lines.length; idx++) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(lines[idx]);
        }
        return sb.toString();
    }

    /**
     * Read a block's header back into facts keys. Scalars come back as strings; list fields
     * as lists of strings in the order written. The parity test compares these with the
     * facts the block was rendered from.
     */
    public static Map<String, Object> parse(String block) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String raw : block.split("\n")) {
            if (raw.equals(HEADER_END)) {
                break;
            }
            if (!raw.startsWith("// ")) {
                continue;
            }
            int colon = raw.indexOf(": ", 3);
            if (colon < 0) {
                continue;
            }
            String key = raw.substring(3, colon);
            String value = raw.substring(colon + 2);
            switch (key) {
                case "param", "local", "decompiler_symbol", "label", "comment", "xref", "jump", "context", "disasm",
                        "line", "plate_issue" -> {
                    @SuppressWarnings("unchecked")
                    List<String> items = (List<String>) out.computeIfAbsent(key, k -> new ArrayList<String>());
                    items.add(value);
                }
                default -> out.put(key, value);
            }
        }
        out.put("body", body(block));
        return out;
    }

    // ------------------------------------------------------------------ helpers

    private static void line(StringBuilder sb, String key, Object value) {
        if (value == null) {
            return;
        }
        sb.append("// ").append(key).append(": ").append(oneLine(value)).append('\n');
    }

    /** One header line per fact: newlines inside a value are written as {@code \n}. */
    static String oneLine(Object value) {
        return value == null ? "" : String.valueOf(value).replace("\r", "").replace("\n", "\\n");
    }

    /** A body-relative offset as {@code +0x14}. */
    static String offset(Object value) {
        return value instanceof Number n ? "+0x" + Long.toHexString(n.longValue()) : str(value);
    }

    private static String joinOrNone(List<Object> items) {
        return items.isEmpty() ? "(none)" : String.join(", ", strings(items));
    }

    private static List<String> strings(List<Object> items) {
        List<String> out = new ArrayList<>(items.size());
        for (Object o : items) {
            out.add(String.valueOf(o));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object value) {
        return value instanceof List<?> l ? (List<Object>) l : List.of();
    }

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }
}
