package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.util.SymbolPathParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.Msg;

import java.util.*;
import java.util.function.BiPredicate;

/**
 * Shared static utility methods used by all service classes.
 * Methods are thread-safe. {@code parseAddress} maintains per-thread error state via a
 * {@link ThreadLocal}; see {@link #getLastParseError()}.
 */
public final class ServiceUtils {

    private ServiceUtils() {} // Prevent instantiation

    // ========================================================================
    // Collection Utilities
    // ========================================================================

    /**
     * Build the standard list-shaped response envelope.
     *
     * <p>Per {@code docs/project-management/MCP_RESPONSE_CONTRACT.md}, every
     * collection-returning tool emits a named plural key plus paging metadata:
     *
     * <pre>{@code {"segments": [...], "count": 7, "offset": 0, "limit": 100, "total": 7}}</pre>
     *
     * <p>{@code total} is the point of the envelope. A bare array cannot tell a
     * caller whether it received everything or the first page of 5,739, and
     * {@code len(items)} cannot either.
     *
     * @param key   plural name for the collection ("segments", "functions")
     * @param all   the full result set, before paging
     * @param offset first item to return; negative values clamp to 0
     * @param limit  maximum items to return; {@code <= 0} means "no limit"
     *               (the key is omitted from the response when unbounded)
     */
    public static Response paged(String key, List<?> all, int offset, int limit) {
        return paged(key, all, offset, limit, null);
    }

    /**
     * As {@link #paged(String, List, int, int)}, with extra fields merged after
     * the standard keys (map name, class_name, note, …).
     */
    public static Response paged(String key, List<?> all, int offset, int limit,
            Map<String, ?> extras) {
        int start = Math.max(0, offset);
        int end = (limit > 0) ? Math.min(all.size(), start + limit) : all.size();
        List<?> page = (start >= all.size()) ? List.of() : all.subList(start, end);
        return pagedEnvelope(key, page, start, limit, all.size(), extras);
    }

    /**
     * Paged envelope when the page was already sliced from a streaming source
     * (property-map iterators) and {@code total} is known without materializing
     * every item. Same keys and limit policy as {@link #paged}.
     */
    public static Response pagedWindow(String key, List<?> page, int offset, int limit,
            int total, Map<String, ?> extras) {
        return pagedEnvelope(key, page, Math.max(0, offset), limit, total, extras);
    }

    private static Response pagedEnvelope(String key, List<?> page, int start, int limit,
            int total, Map<String, ?> extras) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, page);
        out.put("count", page.size());
        out.put("offset", start);
        if (limit > 0) {
            out.put("limit", limit);
        }
        out.put("total", total);
        if (extras != null) {
            for (Map.Entry<String, ?> e : extras.entrySet()) {
                out.put(e.getKey(), e.getValue());
            }
        }
        return Response.ok(out);
    }

    /**
     * Paged envelope for {@code /list_program_items}: one {@code items} array
     * regardless of kind, so agents learn one shape instead of eight.
     */
    public static Response pagedProgramItems(String kind, List<?> all, int offset, int limit) {
        int start = Math.max(0, offset);
        int end = (limit > 0) ? Math.min(all.size(), start + limit) : all.size();
        List<?> page = (start >= all.size()) ? List.of() : all.subList(start, end);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", kind);
        out.put("items", page);
        out.put("count", page.size());
        out.put("offset", start);
        if (limit > 0) {
            out.put("limit", limit);
        }
        out.put("total", all.size());
        return Response.ok(out);
    }

    /**
     * List envelope for tools that do not paginate.
     *
     * <pre>{@code {"entry_points": [...], "count": 12}}</pre>
     */
    public static Response listed(String key, List<?> all) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, all);
        out.put("count", all.size());
        return Response.ok(out);
    }

    /**
     * Safely downcast a List&lt;Object&gt; to List&lt;Map&lt;String,String&gt;&gt;.
     */
    @SuppressWarnings("unchecked")
    public static List<Map<String, String>> convertToMapList(Object obj) {
        if (obj == null) {
            return null;
        }

        if (obj instanceof List) {
            List<Object> objList = (List<Object>) obj;
            List<Map<String, String>> result = new ArrayList<>();

            for (Object item : objList) {
                if (item instanceof Map) {
                    result.add((Map<String, String>) item);
                }
            }

            return result;
        }

        if (obj instanceof String json) {
            String trimmed = json.trim();
            if (trimmed.isEmpty()) {
                return null;
            }

            Object parsed = JsonHelper.parseJson(trimmed);
            List<Map<String, String>> parsedList = JsonHelper.toMapStringList(parsed);
            if (parsedList != null) {
                return parsedList;
            }

            // Some providers stringify arrays directly; parseJson() only handles objects.
            if (trimmed.startsWith("[")) {
                try {
                    parsedList = JsonHelper.toMapStringList(
                        com.google.gson.JsonParser.parseString(trimmed));
                } catch (Exception ignored) {
                    // Fall through and return null below.
                }
            }

            return parsedList;
        }

        return null;
    }

    // ========================================================================
    // String Utilities
    // ========================================================================

    /**
     * Split a comma-separated string into trimmed tokens, skipping blanks.
     * Null or blank input yields an empty list.
     */
    public static List<String> csvTokens(String csv) {
        if (csv == null || csv.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String part : csv.split(",")) {
            String t = part.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }

    /**
     * Check if a string meets quality criteria: 4+ chars, 80%+ printable ASCII.
     */
    public static boolean isQualityString(String str) {
        return isQualityString(str, 4);
    }

    /**
     * Check if a string meets quality criteria: at least {@code minLength} decoded
     * characters and at least 80% printable ASCII (bytes 32..126, {@code \n},
     * {@code \r}, {@code \t}).
     */
    public static boolean isQualityString(String str, int minLength) {
        if (str == null) {
            return false;
        }
        if (minLength > 0 && str.length() < minLength) {
            return false;
        }
        if (str.isEmpty()) {
            return minLength <= 0;
        }

        int printableCount = 0;
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if ((c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t') {
                printableCount++;
            }
        }

        double printableRatio = (double) printableCount / str.length();
        return printableRatio >= 0.80;
    }

    /**
     * Check if a Data item represents string data based on its type name.
     */
    public static boolean isStringData(Data data) {
        if (data == null) return false;

        DataType dt = data.getDataType();
        if (dt == null) return false;
        String name = dt.getName();
        if (name == null) return false;
        String typeName = name.toLowerCase();
        return typeName.contains("string") || typeName.contains("char") || typeName.equals("unicode");
    }

    // ========================================================================
    // Function Utilities
    // ========================================================================

    // ========================================================================
    // Number Conversion
    // ========================================================================

    /**
     * Convert a number to different representations (decimal, hex, binary, octal).
     * Supports hex (0x), binary (0b), octal (0), and decimal input formats.
     *
     * @param text The number string to convert
     * @param size The byte size for masking (1, 2, 4, or 8)
     * @return Formatted string with all representations, or an error message
     */
    /**
     * @throws IllegalArgumentException if {@code text} is null/empty or not parseable as a number
     *     in any supported base -- callers should catch and route to {@code Response.err(...)}.
     */
    public static Map<String, Object> convertNumberData(String text, int size) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("No number provided");
        }

        // A shift by size * 8 wraps at 64 bits, so 16 bytes masked every value to 0 and
        // reported that as the answer; 0 and negatives died in String.format instead.
        if (size < 1 || size > 8) {
            throw new IllegalArgumentException("size must be between 1 and 8 bytes, got " + size);
        }

        try {
            long value;
            String inputType;

            // A leading minus is a two's-complement value at the requested size (-8 is a
            // stack offset as often as 0xFFFFFFF8 is), so parse the magnitude and negate.
            boolean negative = text.startsWith("-");
            String digits = negative ? text.substring(1) : text;

            // Determine input format and parse
            if (digits.startsWith("0x") || digits.startsWith("0X")) {
                value = Long.parseUnsignedLong(digits.substring(2), 16);
                inputType = "hexadecimal";
            } else if (digits.startsWith("0b") || digits.startsWith("0B")) {
                value = Long.parseUnsignedLong(digits.substring(2), 2);
                inputType = "binary";
            } else if (digits.startsWith("0") && digits.length() > 1 && digits.matches("0[0-7]+")) {
                value = Long.parseUnsignedLong(digits, 8);
                inputType = "octal";
            } else {
                value = Long.parseUnsignedLong(digits);
                inputType = "decimal";
            }
            if (negative) {
                value = -value;
            }

            // Handle different sizes with proper masking
            long mask = (size == 8) ? -1L : (1L << (size * 8)) - 1L;
            long maskedValue = value & mask;

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("input", text);
            out.put("input_type", inputType);
            out.put("size", size);
            out.put("decimal_unsigned", Long.toUnsignedString(maskedValue));

            // Signed representation for appropriate sizes
            if (size <= 8) {
                long signedValue = maskedValue;
                if (size < 8) {
                    // Sign extend for smaller sizes
                    long signBit = 1L << (size * 8 - 1);
                    if ((maskedValue & signBit) != 0) {
                        signedValue = maskedValue | (~mask);
                    }
                }
                out.put("decimal_signed", Long.toString(signedValue));
            }

            out.put("hexadecimal", "0x" + Long.toHexString(maskedValue).toUpperCase());
            out.put("binary", "0b" + Long.toBinaryString(maskedValue));
            out.put("octal", "0" + Long.toOctalString(maskedValue));

            // Add size-specific hex representation
            String hexFormat = String.format("%%0%dX", size * 2);
            out.put("hex_padded", "0x" + String.format(hexFormat, maskedValue));

            return out;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid number format: " + text, e);
        }
    }

    /**
     * Check if a function name is auto-generated (not user-assigned).
     * Covers FUN_, Ordinal_, and thunk variants of both.
     */
    public static boolean isAutoGeneratedName(String name) {
        return name.startsWith("FUN_") || name.startsWith("Ordinal_") ||
               name.startsWith("thunk_FUN_") || name.startsWith("thunk_Ordinal_");
    }

    /**
     * Get a function at the given address, falling back to the function containing the address.
     */
    public static Function getFunctionForAddress(Program program, Address addr) {
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
        }
        return func;
    }

    /** A function reference resolved, or the reason it was not (and the message to say so). */
    public record FunctionOrError(Function function, String message) {
        public boolean hasError() { return function == null; }

        /** The failure as a response. Only meaningful when {@link #hasError()}. */
        public Response error() { return Response.err(message); }
    }

    /** How many candidate functions an ambiguity message lists. */
    private static final int MAX_LISTED_CANDIDATES = 8;

    /**
     * Whether a reference is unmistakably an address: a {@code 0x} prefix or a
     * {@code space:offset} form. Anything else, bare hex included, may also be a name.
     */
    private static boolean looksLikeExplicitAddress(String ref) {
        return ref.startsWith("0x") || ref.startsWith("0X") || ref.indexOf(':') >= 0;
    }

    /**
     * The one function a reference names: an address, or a function name.
     *
     * <p>This is the only place that decides what a function reference means; every endpoint
     * that takes one goes through it, so the same text resolves the same way everywhere
     * and fails with the same message. Before it there were two resolvers, and a name typed
     * in the wrong case worked in some tools and not others.
     *
     * <p>Order:
     * <ol>
     *   <li>A bare token (no {@code 0x}, no {@code :}) that exactly names a function is that
     *       function. A function called {@code add} or {@code dead} must not resolve to
     *       whatever lives at {@code 0xadd}.</li>
     *   <li>So is a qualified name, {@code Class::Method} (#737): the function with that full
     *       path, else the ones whose path ends with it.</li>
     *   <li>An address: the function at it, else the function containing it.</li>
     *   <li>A case-insensitive name, only when nothing matched exactly.</li>
     * </ol>
     * A name several functions share (two namespaces, a thunk and its target) is an error
     * listing their addresses, never the first hit: a non-thunk beats a thunk, and if that
     * still leaves more than one, the caller must pass the address. That matches what
     * {@code ProjectProgramProvider.match} does for programs.
     */
    public static FunctionOrError getFunctionOrError(Program program, String ref) {
        if (ref == null || ref.isBlank()) {
            return functionError("Function name or address is required");
        }
        String s = ref.trim();
        boolean explicit = looksLikeExplicitAddress(s);
        boolean qualified = s.contains(Namespace.DELIMITER);

        if (!explicit || qualified) {
            List<Function> exact = functionsNamed(program, s);
            if (!exact.isEmpty()) {
                return pickFunction(exact, s);
            }
        }

        Address addr = parseAddress(program, s);
        if (addr != null) {
            Function func = getFunctionForAddress(program, addr);
            if (func != null) {
                return new FunctionOrError(func, null);
            }
        }
        String parseError = getLastParseError();
        lastParseError.remove();

        if (explicit) {
            List<Function> exact = functionsNamed(program, s);
            if (!exact.isEmpty()) {
                return pickFunction(exact, s);
            }
        }
        List<Function> anyCase = functionsNamedIgnoreCase(program, s);
        if (!anyCase.isEmpty()) {
            return pickFunction(anyCase, s);
        }

        String why;
        if (addr != null) {
            why = "no function at or containing that address, and no function has that name";
        } else if (qualified) {
            why = "no function has that qualified name, and it is not an address";
        } else if (explicit && parseError != null && !parseError.isEmpty()) {
            why = parseError;
        } else {
            why = "not a function name, and not an address";
        }
        return functionError("Function not found: '" + s + "' (" + why + ")");
    }

    /**
     * The entry point of the function a reference names, for call sites that need an
     * {@code Address} rather than a {@link Function}. On failure returns null and leaves
     * the reason in {@link #getLastParseError()}, which every caller already reports.
     *
     * <p>An address argument behaves exactly as {@link #parseAddress}, including an
     * interior address, which stays interior so a following {@code getFunctionAt} still
     * rejects it. A name resolves as in {@link #getFunctionOrError}.
     *
     * <p>That asymmetry is why a dozen tools advertised "function address" and meant it
     * literally, even though the resolver behind them took either form.
     */
    public static Address resolveFunctionAddress(Program program, String ref) {
        String s = ref == null ? "" : ref.trim();
        if (!s.isEmpty() && (!looksLikeExplicitAddress(s) || s.contains(Namespace.DELIMITER))) {
            List<Function> exact = functionsNamed(program, s);
            if (!exact.isEmpty()) {
                FunctionOrError picked = pickFunction(exact, s);
                if (picked.hasError()) {
                    lastParseError.set(picked.message());
                    return null;
                }
                return picked.function().getEntryPoint();
            }
        }
        Address parsed = parseAddress(program, s);
        if (parsed != null) {
            return parsed;
        }
        FunctionOrError byName = getFunctionOrError(program, s);
        if (!byName.hasError()) {
            return byName.function().getEntryPoint();
        }
        lastParseError.set(byName.message());
        return null;
    }

    /** The function a reference names, or null; for callers with nothing to say about a miss. */
    public static Function resolveFunction(Program program, String functionRef) {
        return getFunctionOrError(program, functionRef).function();
    }

    /**
     * The symbol a global name refers to, or null: a symbol in the global namespace, else
     * the first non-function symbol under that name in any namespace. The lookup
     * {@code rename_symbol} runs twice (its naming-rule check, then the rename itself),
     * which used to be two copies that had to agree.
     */
    public static Symbol findGlobalSymbol(Program program, String name) {
        SymbolTable symbolTable = program.getSymbolTable();
        List<Symbol> inGlobalNamespace = symbolTable.getSymbols(name, program.getGlobalNamespace());
        if (!inGlobalNamespace.isEmpty()) {
            return inGlobalNamespace.get(0);
        }
        SymbolIterator anywhere = symbolTable.getSymbols(name);
        while (anywhere.hasNext()) {
            Symbol symbol = anywhere.next();
            if (symbol.getSymbolType() != SymbolType.FUNCTION) {
                return symbol;
            }
        }
        return null;
    }

    private static FunctionOrError functionError(String message) {
        return new FunctionOrError(null, message);
    }

    /** Functions whose simple or qualified name is exactly {@code name}, by entry point. */
    private static List<Function> functionsNamed(Program program, String name) {
        List<Function> found = functionsWithSimpleName(program, name);
        if (name.contains(Namespace.DELIMITER)) {
            // A simple name can hold "::" itself, so both kinds of match count.
            List<String> path = SymbolPathParser.parse(name);
            if (path.size() > 1) {
                found.addAll(byQualifiedName(functionsWithSimpleName(program, path.getLast()),
                    name, String::equals, String::endsWith));
            }
        }
        return found;
    }

    /** The candidates whose full path is {@code name}, else those whose path ends with it. */
    private static List<Function> byQualifiedName(List<Function> candidates, String name,
            BiPredicate<String, String> same, BiPredicate<String, String> endsWith) {
        List<Function> full = new ArrayList<>();
        List<Function> partial = new ArrayList<>();
        for (Function func : candidates) {
            Namespace parent = func.getParentNamespace();
            if (parent == null) {
                continue;
            }
            boolean global = parent.isGlobal();
            String path = global ? func.getName() : parent.getName(true) + Namespace.DELIMITER + func.getName();
            // "Global::" roots a path, as it does in a new name.
            String rooted = func.getProgram().getGlobalNamespace().getName() + Namespace.DELIMITER + path;
            if (same.test(rooted, name) || (!global && same.test(path, name))) {
                full.add(func);
            } else if (!global && endsWith.test(path, Namespace.DELIMITER + name)) {
                partial.add(func);
            }
        }
        return full.isEmpty() ? partial : full;
    }

    private static List<Function> functionsWithSimpleName(Program program, String name) {
        FunctionManager funcManager = program.getFunctionManager();
        Map<Address, Function> found = new LinkedHashMap<>();
        SymbolIterator symbols = program.getSymbolTable().getSymbols(name);
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            if (symbol.getSymbolType() == SymbolType.FUNCTION) {
                Function func = funcManager.getFunctionAt(symbol.getAddress());
                if (func != null) {
                    found.putIfAbsent(func.getEntryPoint(), func);
                }
            }
        }
        return new ArrayList<>(found.values());
    }

    /** Functions whose name matches ignoring case: a linear scan, so a last resort. */
    private static List<Function> functionsNamedIgnoreCase(Program program, String name) {
        List<Function> found = new ArrayList<>();
        List<Function> others = new ArrayList<>();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            (func.getName().equalsIgnoreCase(name) ? found : others).add(func);
        }
        if (name.contains(Namespace.DELIMITER)) {
            found.addAll(byQualifiedName(others, name, String::equalsIgnoreCase,
                (path, suffix) -> path.regionMatches(true, path.length() - suffix.length(),
                    suffix, 0, suffix.length())));
        }
        return found;
    }

    private static FunctionOrError pickFunction(List<Function> candidates, String ref) {
        if (candidates.size() == 1) {
            return new FunctionOrError(candidates.get(0), null);
        }
        List<Function> real = candidates.stream().filter(f -> !f.isThunk()).toList();
        if (real.size() == 1) {
            return new FunctionOrError(real.get(0), null);
        }
        List<String> listed = new ArrayList<>();
        for (Function f : candidates) {
            if (listed.size() == MAX_LISTED_CANDIDATES) {
                break;
            }
            listed.add(f.getEntryPoint() + (f.isThunk() ? " (thunk)" : "")
                + (f.getParentNamespace() != null && !f.getParentNamespace().isGlobal()
                    ? " in " + f.getParentNamespace().getName(true) : ""));
        }
        return functionError("Function name '" + ref + "' is ambiguous: it matches "
            + candidates.size() + " functions (" + String.join(", ", listed)
            + (candidates.size() > listed.size() ? ", ..." : "")
            + "). Pass the address of the one you mean.");
    }

    // ========================================================================
    // Decompiler
    // ========================================================================

    /**
     * Create a {@link DecompInterface} configured to match the Ghidra GUI /
     * analysis decompiler. Applies the program's saved {@link DecompileOptions}
     * via {@link DecompileOptions#grabFromProgram(Program)} — most importantly
     * the "Respect Read-Only Flags" option — so that PIC/GOT- and
     * relocation-indirected accesses fold to their named globals instead of
     * rendering as opaque {@code DAT_} constants.
     *
     * <p>A bare {@code new DecompInterface()} leaves "Respect Read-Only Flags"
     * at the C++ decompiler-core default (OFF), which makes a read-only GOT slot
     * stay an opaque {@code DAT_} rather than being propagated and folded to the
     * symbol it points at. {@code grabFromProgram} restores the GUI-faithful
     * behavior while still respecting any per-program override.
     *
     * <p>{@code setOptions} is applied <em>before</em> {@code openProgram}, per
     * Ghidra's decompiler contract. The returned interface is already opened on
     * {@code program}; the caller owns its lifecycle and must call
     * {@link DecompInterface#dispose()} when finished.
     *
     * @throws DecompilerInitException when the native decompiler cannot start;
     *         the interface is already disposed and the message carries Ghidra's
     *         own reason ({@code getLastMessage()})
     */
    public static DecompInterface createConfiguredDecompiler(Program program) {
        return createConfiguredDecompiler(program, null);
    }

    /**
     * As above, but with a hook to adjust the options before they are applied.
     *
     * <p>Exists so one endpoint can deviate without moving the default for the ten call
     * sites that share {@code decompileFunctionNoRetry}: {@code analyze_function_completeness}
     * counts comment lines in this text, so a change here is a change to a scoring input.
     */
    public static DecompInterface createConfiguredDecompiler(Program program,
            java.util.function.Consumer<DecompileOptions> tune) {
        DecompInterface decomp = new DecompInterface();
        try {
            DecompileOptions opts = new DecompileOptions();
            opts.grabFromProgram(program);              // GUI-faithful; respects per-program setting
            if (tune != null) tune.accept(opts);
            decomp.setOptions(opts);
            decomp.setSimplificationStyle("decompile"); // default style; explicit for consistency
        } catch (RuntimeException | Error e) {
            disposeQuietly(decomp);
            throw e;
        }
        return openOrThrow(decomp, program);           // openProgram AFTER setOptions
    }

    /**
     * Open {@code decomp} on {@code program}, or dispose it and throw
     * {@link DecompilerInitException} carrying Ghidra's {@code getLastMessage()}.
     *
     * <p>{@code openProgram} signals a native decompiler that cannot start by
     * returning {@code false}, not by throwing. Ignoring that left a half-open
     * interface whose first decompile came back cancelled, so every caller
     * reported "cancelled" instead of the reason (#654). Package-private so a test
     * can drive it with a mocked interface; there is no other way in.
     */
    static DecompInterface openOrThrow(DecompInterface decomp, Program program) {
        boolean opened;
        try {
            opened = decomp.openProgram(program);
        } catch (RuntimeException | Error e) {
            disposeQuietly(decomp);
            throw e;
        }
        if (!opened) {
            String reason = null;
            try {
                reason = decomp.getLastMessage();
            } catch (RuntimeException ignored) {
                // The reason is best-effort; the failure itself is not.
            }
            disposeQuietly(decomp);
            String name = null;
            try {
                name = program != null ? program.getName() : null;
            } catch (RuntimeException ignored) {
                // A closed program can refuse even its name; the message survives without it.
            }
            throw new DecompilerInitException(name, reason);
        }
        return decomp;
    }

    private static void disposeQuietly(DecompInterface decomp) {
        try {
            decomp.dispose();
        } catch (RuntimeException ignored) {
            // Disposing an interface whose process never started can throw; it is gone either way.
        }
    }

    // ========================================================================
    // Language variants
    // ========================================================================

    /**
     * One selectable SLEIGH language variant for a program's
     * processor/endian/size, as Ghidra's language picker would list it.
     *
     * <p>{@code decoder} is the {@code .sla} the variant loads — the compiled
     * SLEIGH decoder, not a label. Two variants sharing one are the same decoder
     * configured differently; two variants with different ones are different
     * programs for turning bytes into instructions. That distinction is what
     * decides whether the advisory fires: see
     * {@link LanguageVariants#isAmbiguous}.
     */
    public record VariantChoice(String variant, String languageId, String description,
                                String decoder) {}

    /**
     * A processor/endian/size bucket as enumerated once and reused.
     *
     * <p>{@code enumerationFailed} is carried rather than swallowed. When
     * Ghidra's language table cannot be walked, the bucket degrades to the single
     * loaded variant and the advisory silently stops firing — which looks exactly
     * like an unambiguous processor. Recording it lets the response say so
     * instead of quietly asserting a fact it could not establish.
     */
    private record VariantBucket(List<VariantChoice> choices, boolean enumerationFailed) {}

    /**
     * Memoized variant buckets, keyed by the program's own language id.
     *
     * <p>Walking Ghidra's language table is cheap but not free, and
     * {@code /get_functions} stamps every bundle carrying C -- once per entry in
     * bulk mode -- on what is among the hottest endpoints in the server. The key
     * is safe because a program's language id is fixed for as long as it
     * describes that program: changing the language (Set Language, or a
     * re-import) yields a different id and therefore a different cache entry.
     */
    private static final Map<String, VariantBucket> VARIANT_CACHE =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Every language variant Ghidra offers for this program's processor at the
     * <em>same</em> endian and size, plus the variant the program is actually
     * loaded under.
     *
     * <p>Endian and size are held fixed on purpose. Those two columns come off
     * the file header and the loader gets them right; the variant column is the
     * one it guesses. Widening the bucket to every language sharing a processor
     * would offer a 32-bit program a set of 64-bit answers and turn a precise
     * question into a menu.
     *
     * <p>The loaded variant is unioned in because {@code getLanguageDescriptions(false)}
     * omits deprecated languages: without it, a program imported under a
     * deprecated or since-removed processor module would be refused with no legal
     * answer available.
     */
    public static List<VariantChoice> languageVariantChoices(Program program) {
        return variantBucket(program).choices();
    }

    private static VariantBucket variantBucket(Program program) {
        VariantBucket empty = new VariantBucket(List.of(), false);
        if (program == null) return empty;
        ghidra.program.model.lang.Language lang = program.getLanguage();
        if (lang == null) return empty;
        ghidra.program.model.lang.LanguageDescription ld = lang.getLanguageDescription();
        if (ld == null) return empty;
        String languageId = lang.getLanguageID().getIdAsString();

        return VARIANT_CACHE.computeIfAbsent(languageId, key -> {
            List<VariantChoice> found = new ArrayList<>();
            boolean failed = false;
            try {
                ghidra.program.model.lang.LanguageService svc =
                        ghidra.program.util.DefaultLanguageService.getLanguageService();
                String processor = String.valueOf(ld.getProcessor());
                for (ghidra.program.model.lang.LanguageDescription d :
                        svc.getLanguageDescriptions(false)) {
                    if (!processor.equals(String.valueOf(d.getProcessor()))) continue;
                    if (!Objects.equals(d.getEndian(), ld.getEndian())) continue;
                    if (d.getSize() != ld.getSize()) continue;
                    found.add(new VariantChoice(d.getVariant(),
                            d.getLanguageID().getIdAsString(), d.getDescription(),
                            decoderOf(d)));
                }
            } catch (Throwable t) {
                // A processor module that cannot enumerate must not take the
                // decompiler down with it. The bucket degrades to the single
                // loaded variant, which reads as "unambiguous" — so the failure
                // is recorded and reported rather than inferred away.
                failed = true;
                Msg.warn(ServiceUtils.class,
                        "Could not enumerate language variants for " + key + ": " + t);
            }

            String loaded = LanguageVariants.normalize(ld.getVariant());
            boolean hasLoaded = false;
            for (VariantChoice c : found) {
                if (loaded.equalsIgnoreCase(LanguageVariants.normalize(c.variant()))) {
                    hasLoaded = true;
                    break;
                }
            }
            if (!hasLoaded) {
                found.add(new VariantChoice(ld.getVariant(), key, ld.getDescription(),
                        decoderOf(ld)));
            }

            // "default" first, then alphabetical. Deterministic ordering keeps the
            // advisory and refusal text stable across calls, which matters when
            // they are the thing a caller is expected to read and act on.
            found.sort((a, b) -> {
                String ka = LanguageVariants.key(a.variant());
                String kb = LanguageVariants.key(b.variant());
                int ra = "default".equals(ka) ? 0 : 1;
                int rb = "default".equals(kb) ? 0 : 1;
                return ra != rb ? Integer.compare(ra, rb) : ka.compareTo(kb);
            });
            return new VariantBucket(List.copyOf(found), failed);
        });
    }

    /**
     * The SLEIGH decoder a language loads, as a stable identifier.
     *
     * <p>{@code SleighLanguageProvider} sets the {@code .sla} on every
     * description it builds out of an {@code .ldefs} and throws if the file is
     * missing, so this is populated for anything {@code DefaultLanguageService}
     * hands back. A description that is not a Sleigh one, or that somehow has no
     * {@code .sla}, falls back to its own language id — which makes it distinct
     * from every other row and so counts as its own decoder. That errs toward
     * showing the advisory, which costs a sentence; erring the other way would
     * silently drop it.
     */
    private static String decoderOf(ghidra.program.model.lang.LanguageDescription d) {
        generic.jar.ResourceFile sla = slaFileOf(d);
        if (sla != null) return sla.getAbsolutePath();
        return d.getLanguageID().getIdAsString();
    }

    /**
     * The {@code .sla} behind a Sleigh language description, on either side of the Ghidra 12.2
     * API move: 12.1.x has {@code ghidra.program.model.lang.SleighLanguageDescription#getSlaFile()};
     * 12.2 moved the class to {@code ghidra.app.plugin.processors.sleigh} and reaches the file via
     * {@code getLanguageFile().getSlaFile()}. Resolved reflectively so one build runs on both.
     * Returns null for non-Sleigh descriptions or an unknown API shape.
     */
    private static generic.jar.ResourceFile slaFileOf(Object description) {
        try {
            if (invokeNoArg(description, "getSlaFile") instanceof generic.jar.ResourceFile direct) {
                return direct;
            }
            Object languageFile = invokeNoArg(description, "getLanguageFile");
            if (languageFile != null
                    && invokeNoArg(languageFile, "getSlaFile") instanceof generic.jar.ResourceFile viaFile) {
                return viaFile;
            }
        } catch (ReflectiveOperationException | RuntimeException e) {
            // fall through: caller uses the language id instead
        }
        return null;
    }

    private static Object invokeNoArg(Object target, String methodName) throws ReflectiveOperationException {
        java.lang.reflect.Method m;
        try {
            m = target.getClass().getMethod(methodName);
        } catch (NoSuchMethodException e) {
            return null;
        }
        return m.invoke(target);
    }

    /** The variant a program is loaded under, or "" when it cannot be determined. */
    public static String loadedVariant(Program program) {
        if (program == null) return "";
        ghidra.program.model.lang.Language lang = program.getLanguage();
        if (lang == null) return "";
        ghidra.program.model.lang.LanguageDescription ld = lang.getLanguageDescription();
        return ld == null ? "" : LanguageVariants.normalize(ld.getVariant());
    }

    /** Just the variant names from {@link #languageVariantChoices}. */
    public static List<String> languageVariantNames(Program program) {
        List<String> names = new ArrayList<>();
        for (VariantChoice c : languageVariantChoices(program)) names.add(c.variant());
        return names;
    }

    /**
     * Whether this program's processor offers more than one SLEIGH <em>decoder</em>
     * at its endian and size — the test that decides whether decompiler output
     * carries the ambiguity advisory.
     *
     * @see LanguageVariants#isAmbiguous for the measurement behind counting
     *      decoders rather than variant rows, and for what that proxy misses
     */
    public static boolean variantAmbiguous(Program program) {
        List<String> decoders = new ArrayList<>();
        for (VariantChoice c : languageVariantChoices(program)) decoders.add(c.decoder());
        return LanguageVariants.isAmbiguous(decoders);
    }

    /**
     * Whether Ghidra's language table could not be walked for this program, so
     * {@link #variantAmbiguous} is reporting ignorance rather than a single
     * variant.
     */
    public static boolean variantEnumerationFailed(Program program) {
        return variantBucket(program).enumerationFailed();
    }

    /** The variant candidates rendered for a JSON response body. */
    public static List<Map<String, Object>> languageVariantsAsJson(Program program) {
        String loaded = loadedVariant(program);
        List<Map<String, Object>> out = new ArrayList<>();
        for (VariantChoice c : languageVariantChoices(program)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("variant", c.variant());
            m.put("language_id", c.languageId());
            m.put("description", c.description());
            // The decoder's file name, not its path: the path differs per
            // installation and would make every snapshot machine-specific, while
            // the name is what makes two rows visibly the same decoder.
            m.put("decoder", decoderName(c.decoder()));
            m.put("loaded", loaded.equalsIgnoreCase(LanguageVariants.normalize(c.variant())));
            out.add(m);
        }
        return out;
    }

    /** The trailing path element of a decoder identifier, for display. */
    private static String decoderName(String decoder) {
        String d = LanguageVariants.normalize(decoder);
        int slash = Math.max(d.lastIndexOf('/'), d.lastIndexOf('\\'));
        return slash >= 0 ? d.substring(slash + 1) : d;
    }

    /**
     * The variant check every decompile tool runs before producing output.
     * Returns {@code null} when the call may proceed, or a structured rejection
     * naming the loaded variant and the remedy.
     *
     * <p>This fires only when the caller <em>named</em> a variant and named one
     * the program is not loaded under. Omitting {@code variant=} is always
     * accepted: the response is labelled with what actually ran, and on a
     * multi-decoder processor it carries the ambiguity advisory. See
     * {@link LanguageVariants} for why the parameter is not mandatory.
     *
     * <p>Shared rather than copied, for the same reason the eviction guard is
     * shared across its three writers: a rule that only one entry point enforces
     * is a rule the next tool in the chain steps around. Four endpoints return
     * decompiler-produced C to a caller — /get_functions (decompiled_code and
     * call_context, single and bulk mode), /force_decompile,
     * /analyze_function_complete, /analyze_for_documentation — and all four
     * consult this check. Endpoints
     * that merely decompile internally to derive a score or a field-usage map
     * (/analyze_function_completeness, /analyze_struct_field_usage) do not: they
     * hand back no pseudocode, so there is nothing for a caller to misread as
     * verified output.
     *
     * @see LanguageVariants for the decision table and why a mismatch is a
     *      refusal rather than a warning field
     */
    public static Response variantGate(Program program, String requestedVariant) {
        Map<String, Object> rejection = variantRejectionData(program, requestedVariant);
        return rejection == null ? null : Response.ok(rejection);
    }

    /**
     * The gate's refusal as a plain map, or {@code null} when the selection is
     * acceptable.
     *
     * <p>Composite tools that return pseudocode as one field among many
     * (/analyze_function_complete, /analyze_for_documentation) embed this instead
     * of failing the whole call: the rest of their payload is still worth having,
     * but the pseudocode field itself must not travel under a label the program
     * contradicts. Without that, a caller refused by /get_functions could
     * simply ask a composite for the same C and get it — the rule would be a
     * speed bump rather than a rule.
     */
    public static Map<String, Object> variantRejectionData(Program program, String requestedVariant) {
        if (program == null) return null;
        ghidra.program.model.lang.Language lang = program.getLanguage();
        if (lang == null) return null;
        ghidra.program.model.lang.LanguageDescription ld = lang.getLanguageDescription();
        if (ld == null) return null;

        String languageId = lang.getLanguageID().getIdAsString();
        String loaded = ld.getVariant();
        LanguageVariants.Rejection rejection = LanguageVariants.check(
                languageId, loaded, languageVariantNames(program), requestedVariant);
        if (rejection == null) return null;

        return JsonHelper.mapOf(
                "status", "rejected",
                "error", rejection.error(),
                "issue", rejection.error(),
                "program", program.getName(),
                "language_id", languageId,
                "processor", String.valueOf(lang.getProcessor()),
                "loaded_variant", loaded,
                "available_variants", languageVariantsAsJson(program),
                "message", rejection.message(),
                "suggestion", rejection.suggestion());
    }

    /**
     * Stamp the language the output was produced under onto a decompiler
     * response, and say so when that language was a guess between real
     * alternatives.
     *
     * <p>This is the half of the variant work that is unconditional. Decompiled
     * C used to travel with no record of the dialect that produced it, so a
     * transcript full of PowerPC pseudocode could not be audited after the fact
     * for which of eleven variants decoded it. {@code language_id} and
     * {@code variant} fix that at negligible cost, on every response, for every
     * program — there is no processor for which the label is not worth having.
     *
     * <p>On a processor whose variants load more than one SLEIGH decoder, three
     * further fields ride along: {@code variant_ambiguous}, the candidate names,
     * and a sentence saying the loader guessed. They are the replacement for the
     * mandatory-parameter gate this started as — visible at the moment the C is
     * handed over, costing nobody an outage. They are deliberately absent on
     * unambiguous processors rather than present-and-false: a field that is
     * always there and almost always false is a field readers learn to skip, and
     * this one is only worth anything if it is read.
     */
    public static void putLanguageSelection(Map<String, Object> out, Program program) {
        if (out == null || program == null) return;
        ghidra.program.model.lang.Language lang = program.getLanguage();
        if (lang == null) return;
        out.put("language_id", lang.getLanguageID().getIdAsString());
        ghidra.program.model.lang.LanguageDescription ld = lang.getLanguageDescription();
        if (ld == null) return;
        out.put("variant", ld.getVariant());

        if (variantEnumerationFailed(program)) {
            // Ignorance, reported. Without this the response looks exactly like
            // one from a processor that genuinely offers a single variant.
            out.put("variant_enumeration_failed", true);
            return;
        }
        if (variantAmbiguous(program)) {
            out.put("variant_ambiguous", true);
            out.put("variant_candidates", languageVariantNames(program));
            out.put("variant_notice",
                    LanguageVariants.ambiguityNotice(languageVariantNames(program),
                            ld.getVariant()));
        }
    }

    // ========================================================================
    // Program Resolution
    // ========================================================================

    /**
     * Type-safe result from program resolution.
     * Replaces the Object[] {Program, String} pattern used across all services.
     */
    public record ProgramOrError(Program program, Response error) {
        public boolean hasError() { return program == null; }
    }

    /**
     * The program a name resolves to ({@link #getProgramOrError}), or a {@link Refusal} with the
     * same message. Tools take a {@code Program} parameter instead; this is for code that only
     * has a name.
     */
    public static Program requireProgram(ProgramProvider provider, String programName) {
        ProgramOrError pe = getProgramOrError(provider, programName);
        if (pe.hasError()) {
            throw new Refusal(pe.error() instanceof Response.Err err ? err.message() : pe.error().toJson());
        }
        return pe.program();
    }

    /**
     * Which program this HTTP request actually resolved, if any.
     *
     * <p>HTTP threads are pooled. An uncleared value lets request N+1 inherit
     * request N's program name and report data as belonging to a binary it never
     * touched — the multi-program survey confusion wearing an authoritative label.
     * {@link AnnotationScanner} clears on entry and in {@code finally}; background
     * jobs (SweepJob, DirtyQueue) do not use this path.
     */
    private static final ThreadLocal<Program> resolvedProgram = new ThreadLocal<>();

    /** Record the resolved program for response labeling. Call only on success. */
    static void recordResolvedProgram(Program program) {
        if (program != null) {
            resolvedProgram.set(program);
        }
    }

    /** Clear before/after each annotation-driven request (entry + finally). */
    public static void clearResolvedProgramName() {
        resolvedProgram.remove();
    }

    /** Peek the name recorded for this thread, or null if none. */
    public static String peekResolvedProgramName() {
        Program program = resolvedProgram.get();
        return program != null ? program.getName() : null;
    }

    /** The program this request resolved, or null if none. */
    static Program peekResolvedProgram() {
        return resolvedProgram.get();
    }

    /**
     * Format the open-program list for error messages (leading space when non-empty).
     */
    private static String formatAvailablePrograms(ProgramProvider provider) {
        Program[] all = provider.getAllOpenPrograms();
        if (all == null || all.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(" Available programs: ");
        for (int i = 0; i < all.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(all[i].getName());
        }
        return sb.toString();
    }

    /**
     * Resolve the target program by name, or the sole open program when name is omitted.
     *
     * <p>When {@code programName} is omitted (null/blank):
     * <ul>
     *   <li>exactly one program open → that program (no verbosity tax on the common case)</li>
     *   <li>more than one open → error naming every open program; with more than one
     *       candidate, guessing is never acceptable. Measured failure mode: a
     *       17-program survey that omitted {@code program} returned the same binary's
     *       numbers 17 times because headless never reassigned {@code currentProgram}
     *       after the first load.</li>
     *   <li>zero open → {@code "No program loaded."}</li>
     * </ul>
     * An explicit name that misses keeps the existing not-found error.
     *
     * <p>{@code /switch_program} does NOT create an exemption for later calls —
     * having switched N calls ago is exactly the stale implicit state this closes.
     * Endpoints whose contract IS the active program use
     * {@link #getActiveProgramOrError} instead.
     */
    public static ProgramOrError getProgramOrError(ProgramProvider provider, String programName) {
        if (programName != null && !programName.isEmpty()) {
            Program program;
            try {
                program = provider.getProgram(programName);
            } catch (AmbiguousProgramException | UnsavedRecoveryException e) {
                return new ProgramOrError(null, ServiceUtils.fail(e));
            }
            if (program == null) {
                return new ProgramOrError(null, Response.err(
                        "Program not found: " + programName + formatAvailablePrograms(provider)));
            }
            recordResolvedProgram(program);
            return new ProgramOrError(program, null);
        }

        // Omitted: refuse to guess when more than one program is open.
        Program[] all = provider.getAllOpenPrograms();
        if (all != null && all.length > 1) {
            StringBuilder names = new StringBuilder();
            for (int i = 0; i < all.length; i++) {
                if (i > 0) names.append(", ");
                names.append(all[i].getName());
            }
            return new ProgramOrError(null, Response.err(
                    "Multiple programs open; 'program' is required. Open programs: " + names));
        }

        Program program = provider.getCurrentProgram();
        if (program == null) {
            return new ProgramOrError(null, Response.err(
                    "No program loaded." + formatAvailablePrograms(provider)));
        }
        recordResolvedProgram(program);
        return new ProgramOrError(program, null);
    }

    /**
     * Resolve the active (current) program without the multi-program omit rule.
     *
     * <p>Use ONLY for endpoints whose contract IS the active program:
     * {@code /get_ui_cursor} (program facet), {@code /list_open_programs},
     * {@code /switch_program}. A distinct helper (not a boolean on
     * {@link #getProgramOrError}) keeps the exemption a greppable list rather
     * than a flag someone can flip by accident.
     *
     * <p>{@code /switch_program} does NOT create an exemption for later calls —
     * having switched N calls ago is exactly the stale implicit state
     * {@link #getProgramOrError} closes. That is deliberate.
     */
    public static ProgramOrError getActiveProgramOrError(ProgramProvider provider) {
        Program program = provider.getCurrentProgram();
        if (program == null) {
            // Distinguish "nothing is open" from "several are open and none is
            // active". Headless no longer has a current-program concept, so this
            // returns null the moment a second program opens — and answering
            // "No program loaded." while listing two loaded programs is a message
            // that contradicts its own evidence.
            Program[] all = provider.getAllOpenPrograms();
            String message = (all != null && all.length > 1)
                    ? "Multiple programs open and none is active; 'program' is required."
                            + formatAvailablePrograms(provider)
                    : "No program loaded." + formatAvailablePrograms(provider);
            return new ProgramOrError(null, Response.err(message));
        }
        recordResolvedProgram(program);
        return new ProgramOrError(program, null);
    }

    // ========================================================================
    // Address Resolution
    // ========================================================================

    /** Holds the error message from the most recent failed parseAddress call on this thread. */
    private static final ThreadLocal<String> lastParseError = new ThreadLocal<>();

    /**
     * Get the error message from the most recent failed parseAddress() call on the current thread.
     * Returns null if the last call succeeded or if parseAddress has not been called.
     * Must be checked immediately after a null return from parseAddress, before any other call.
     */
    public static String getLastParseError() {
        return lastParseError.get();
    }

    /** A failure's message for a Response: the cause an ExecutionException wraps, else its class name when it has none. */
    public static String failureMessage(Throwable e) {
        Throwable t = e instanceof java.util.concurrent.ExecutionException && e.getCause() != null ? e.getCause() : e;
        return t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
    }

    /** {@link Response#err} whose text is {@link #failureMessage(Throwable)}. */
    public static Response fail(Throwable e) {
        return Response.err(failureMessage(e));
    }

    /** {@link Response#err} shaped {@code what + " failed: " + failureMessage(e)}. */
    public static Response fail(String what, Throwable e) {
        return Response.err(what + " failed: " + failureMessage(e));
    }

    /**
     * Parse an address string using the program's AddressFactory.
     * Accepts both plain hex (e.g., "0x1000") and segment:offset (e.g., "mem:1000", "code:ff00",
     * "EXTERNAL:00000012").
     *
     * Returns null on failure and sets the thread-local error message (read via getLastParseError()).
     *
     * THREADING: Must be called on the HTTP worker thread, BEFORE entering any
     * threadingStrategy.executeRead/executeWrite lambda. A ThreadLocal set inside the
     * lambda is invisible to the caller after execute* returns — set it beforehand.
     */
    public static Address parseAddress(Program program, String addressStr) {
        lastParseError.remove();
        if (addressStr == null || addressStr.isBlank()) {
            lastParseError.set("Address parameter is required.");
            return null;
        }
        addressStr = addressStr.strip();

        // Detect array-shaped input. Workers occasionally send a JSON array
        // of addresses for the `address` parameter when they meant to use the
        // batch-comments inner lists (decompiler_comments / disassembly_comments).
        // The default error message ("could not be resolved... try <space>:<hex>")
        // misled at least one worker into prepending "ram:" to the array, then
        // retrying with the same wrong shape. Detect and fail fast with a
        // structured hint instead.
        if (addressStr.startsWith("[")) {
            lastParseError.set("Address must be a single string, not an array. "
                    + "Got: " + (addressStr.length() > 80 ? addressStr.substring(0, 80) + "..." : addressStr) + ". "
                    + "If you're calling batch_set_comments, the top-level `address` is the "
                    + "function entry only; per-line addresses go inside the `decompiler_comments` "
                    + "and `disassembly_comments` arrays as objects like {\"address\": \"0x...\", \"comment\": \"...\"}. "
                    + "If you're addressing a single location, pass one hex string like \"0x6ff6a4a0\".");
            return null;
        }

        // Detect a delimited multi-address string, e.g. "10020295;100202af;..." — another
        // shape workers send when they meant to use the batch-comments inner lists. The plain
        // "could not be resolved... try <space>:<hex>" message used to suggest prepending the
        // space name to the WHOLE string, and the retry ("ram:..;ram:..") then produced a
        // second, self-contradictory "Unknown address space 'ram'. Available: ram" error.
        // Fail fast with the same structured hint as the array case instead. (addressStr is
        // already stripped, so any remaining whitespace is internal — i.e. list-shaped.)
        boolean looksLikeList = addressStr.indexOf(';') >= 0
                || addressStr.indexOf(',') >= 0
                || addressStr.chars().anyMatch(Character::isWhitespace);
        if (looksLikeList) {
            lastParseError.set("Address must be a single location, not a list. "
                    + "Got: " + (addressStr.length() > 80 ? addressStr.substring(0, 80) + "..." : addressStr) + ". "
                    + "If you're calling batch_set_comments, the top-level `address` is the "
                    + "function entry only; per-line addresses go inside the `decompiler_comments` "
                    + "and `disassembly_comments` arrays as objects like {\"address\": \"0x...\", \"comment\": \"...\"}. "
                    + "If you're addressing a single location, pass one hex string like \"0x6ff6a4a0\".");
            return null;
        }

        // Detect if this is a segment:offset form for better error messages
        boolean hasColon = addressStr.contains(":");

        // Build a resolution candidate. AddressFactory rejects a "0x" prefix on the
        // OFFSET, so strip it from the part after the last colon. The SPACE NAME is
        // left untouched — overlay space names (e.g. "cli.Initial") are case-sensitive
        // and Ghidra accepts both ':' and '::' separators.
        String candidate = addressStr;
        if (hasColon) {
            int lastColon = addressStr.lastIndexOf(':');
            String prefix = addressStr.substring(0, lastColon + 1); // includes ':' or trailing of '::'
            String offset = addressStr.substring(lastColon + 1);
            if (offset.startsWith("0x") || offset.startsWith("0X")) {
                offset = offset.substring(2);
            }
            candidate = prefix + offset;
        }

        // 1) Exact-case attempt (handles overlays and correctly-cased physical spaces).
        try {
            Address addr = program.getAddressFactory().getAddress(candidate);
            if (addr != null) return addr;
        } catch (Exception ignored) {}

        // 2) Case-insensitive space-name fallback. Preserves the forgiving behavior for
        //    physical input like "MEM:0x1000" without blindly lowercasing (which would
        //    break case-sensitive overlay names).
        if (hasColon) {
            int firstColon = candidate.indexOf(':');
            String spaceName = candidate.substring(0, firstColon);
            String offset = candidate.substring(candidate.lastIndexOf(':') + 1);
            AddressSpace match = findSpaceIgnoreCase(program, spaceName);
            if (match != null && !match.getName().equals(spaceName)) {
                try {
                    Address addr = program.getAddressFactory().getAddress(match.getName() + ":" + offset);
                    if (addr != null) return addr;
                } catch (Exception ignored) {}
            }
        }

        // Build a rich error message listing available spaces (including overlays)
        String available = buildAvailableSpacesHint(program);
        if (hasColon) {
            String spaceName = candidate.substring(0, candidate.indexOf(':'));
            String offsetPart = candidate.substring(candidate.lastIndexOf(':') + 1);
            if (isKnownSpace(program, spaceName)) {
                lastParseError.set("Could not resolve offset '" + offsetPart
                    + "' in address space '" + spaceName + "'. Check that it is valid hex "
                    + "within that space's range. Available spaces: " + available + ".");
            } else {
                lastParseError.set("Unknown address space '" + spaceName + "' in '" + addressStr
                    + "'. Available spaces: " + available + ".");
            }
        } else {
            lastParseError.set("Address '" + addressStr
                + "' could not be resolved in the default address space. "
                + "Available spaces: " + available
                + ". Try <space>:<hex> (e.g., " + buildSpaceSuggestion(program, addressStr) + ").");
        }
        return null;
    }

    /**
     * Return enriched address fields as a Map for JSON responses.
     * Always includes "address" (plain hex, no space prefix).
     * Includes "address_full" and "address_space" when the address is in an overlay
     * space (so it round-trips correctly) OR when the program has >1 physical space.
     * If program is null and the address is non-overlay, emits only "address".
     */
    public static Map<String, Object> addressToJson(Address address, Program program) {
        String plainHex = address.toString(false);
        boolean isOverlay = address.getAddressSpace().isOverlaySpace();
        boolean isExternal = address.getAddressSpace().getType() == AddressSpace.TYPE_EXTERNAL;
        // Overlay and external addresses must ALWAYS carry the qualifier: their bare hex
        // can re-resolve to the wrong logical space. For non-overlay, non-external addresses
        // keep the existing rule (qualify only when there is real physical ambiguity).
        if (!isOverlay && !isExternal && (program == null || getPhysicalSpaceCount(program) <= 1)) {
            return JsonHelper.mapOf("address", plainHex);
        }
        String spaceName = address.getAddressSpace().getName();
        return JsonHelper.mapOf(
            "address",       plainHex,
            "address_full",  address.toString(),
            "address_space", spaceName
        );
    }

    /**
     * Count the number of real (physical) address spaces in the program.
     * Excludes Ghidra internal pseudo-spaces (EXTERNAL, STACK, HASH, OTHER, REGISTER)
     * and overlay spaces (which map onto existing physical spaces and must not be double-counted).
     * Only spaces of TYPE_RAM or TYPE_CODE are counted.
     */
    public static int getPhysicalSpaceCount(Program program) {
        int count = 0;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) continue;
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                count++;
            }
        }
        return count;
    }

    /**
     * Count the program's overlay address spaces (regardless of base type).
     * Overlay addresses must be qualified with their space name; this is
     * orthogonal to {@link #getPhysicalSpaceCount} (which measures physical
     * ambiguity for plain hex addresses).
     */
    public static int getOverlaySpaceCount(Program program) {
        int count = 0;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) count++;
        }
        return count;
    }

    /**
     * True if {@code spaceName} (case-insensitive) names a known address space in the
     * program — a physical RAM/CODE space OR an overlay space (overlays carry their own
     * types, e.g. TYPE_OTHER for ".shstrtab"). Used to distinguish a genuinely unknown
     * space from a known space with a bad offset when building parse errors.
     */
    private static boolean isKnownSpace(Program program, String spaceName) {
        return findSpaceIgnoreCase(program, spaceName) != null;
    }

    /**
     * Find the address space whose name matches {@code spaceName} case-insensitively.
     * Considers overlay spaces (any type) and physical RAM/CODE spaces. Returns null
     * if none match. Used by parseAddress's case-insensitive fallback.
     */
    private static AddressSpace findSpaceIgnoreCase(Program program, String spaceName) {
        if (spaceName == null || spaceName.isEmpty()) return null;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            boolean eligible = space.isOverlaySpace()
                    || space.getType() == AddressSpace.TYPE_RAM
                    || space.getType() == AddressSpace.TYPE_CODE
                    || space.getType() == AddressSpace.TYPE_EXTERNAL;
            if (eligible && space.getName().equalsIgnoreCase(spaceName)) {
                return space;
            }
        }
        return null;
    }

    private static String buildAvailableSpacesHint(Program program) {
        StringBuilder physical = new StringBuilder();
        StringBuilder external = new StringBuilder();
        StringBuilder overlays = new StringBuilder();
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) {
                if (overlays.length() > 0) overlays.append(", ");
                overlays.append(space.getName());
                continue;
            }
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                if (physical.length() > 0) physical.append(", ");
                physical.append(space.getName());
            } else if (type == AddressSpace.TYPE_EXTERNAL) {
                if (external.length() > 0) external.append(", ");
                external.append(space.getName());
            }
        }
        if (physical.length() == 0 && external.length() == 0 && overlays.length() == 0) return "(none)";
        StringBuilder out = new StringBuilder(physical.length() > 0 ? physical.toString() : "");
        if (external.length() > 0) {
            if (out.length() > 0) out.append(", ");
            out.append("[external] ").append(external);
        }
        if (overlays.length() > 0) {
            if (out.length() > 0) out.append(", ");
            out.append("[overlays] ").append(overlays);
        }
        return out.toString();
    }

    private static String buildSpaceSuggestion(Program program, String rawOffset) {
        // Strip leading 0x if present
        String hex = rawOffset.toLowerCase().startsWith("0x") ? rawOffset.substring(2) : rawOffset;
        // rawOffset isn't guaranteed to be a hex address -- a caller that passes a
        // decompiler-visible label (e.g. Ghidra's own "DAT_<addr>" auto-name for an
        // unresolved data reference) lands here too, since that's exactly the
        // "couldn't resolve this as an address" path. Blindly echoing it back
        // produces a nonsensical suggestion like "ram:DAT_41544144" -- still not
        // valid hex, so retrying it would just fail the same way. Confirmed live
        // 2026-07-26. Fall back to a generic placeholder when the input isn't
        // actually hex, so the suggested example is always something that would
        // really work.
        if (!hex.matches("[0-9a-fA-F]+")) {
            hex = "1000";
        }
        StringBuilder sb = new StringBuilder();
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) continue;
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(space.getName()).append(":").append(hex);
            } else if (type == AddressSpace.TYPE_EXTERNAL) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(space.getName()).append(":").append(hex);
            }
        }
        return sb.length() > 0 ? sb.toString() : "<space>:" + hex;
    }

    // ========================================================================
    // Data Type Resolution
    // ========================================================================

    /**
     * Maps common C type names to Ghidra built-in DataType instances.
     */
    public static DataType resolveWellKnownType(String typeName) {
        switch (typeName.toLowerCase()) {
            case "int":        return IntegerDataType.dataType;
            case "uint":       return UnsignedIntegerDataType.dataType;
            case "short":      return ShortDataType.dataType;
            case "ushort":     return UnsignedShortDataType.dataType;
            case "long":       return LongDataType.dataType;
            case "ulong":      return UnsignedLongDataType.dataType;
            case "longlong":
            case "long long":  return LongLongDataType.dataType;
            case "char":       return CharDataType.dataType;
            case "uchar":      return UnsignedCharDataType.dataType;
            case "float":      return FloatDataType.dataType;
            case "double":     return DoubleDataType.dataType;
            case "bool":
            case "boolean":    return BooleanDataType.dataType;
            case "void":       return VoidDataType.dataType;
            case "byte":       return ByteDataType.dataType;
            case "sbyte":      return SignedByteDataType.dataType;
            case "word":       return WordDataType.dataType;
            case "dword":      return DWordDataType.dataType;
            case "qword":      return QWordDataType.dataType;
            case "int8_t":
            case "int8":       return SignedByteDataType.dataType;
            case "uint8_t":
            case "uint8":      return ByteDataType.dataType;
            case "int16_t":
            case "int16":      return ShortDataType.dataType;
            case "uint16_t":
            case "uint16":     return UnsignedShortDataType.dataType;
            case "int32_t":
            case "int32":      return IntegerDataType.dataType;
            case "uint32_t":
            case "uint32":     return UnsignedIntegerDataType.dataType;
            case "int64_t":
            case "int64":      return LongLongDataType.dataType;
            case "uint64_t":
            case "uint64":     return UnsignedLongLongDataType.dataType;
            case "size_t":     return UnsignedIntegerDataType.dataType;
            case "unsigned int": return UnsignedIntegerDataType.dataType;
            case "unsigned short": return UnsignedShortDataType.dataType;
            case "unsigned long": return UnsignedLongDataType.dataType;
            case "unsigned long long": return UnsignedLongLongDataType.dataType;
            case "unsigned char": return UnsignedCharDataType.dataType;
            case "signed char": return SignedByteDataType.dataType;
            default:           return null;
        }
    }

    /**
     * Resolves a data type by name, handling common types, pointer types, and array types.
     * @param dtm The data type manager
     * @param typeName The type name to resolve
     * @return The resolved DataType, or null if not found
     */
    public static DataType resolveDataType(DataTypeManager dtm, String typeName) {
        try {
            return resolveDataTypeInternal(dtm, typeName);
        } catch (IllegalArgumentException e) {
            // Ghidra's CategoryPath(String) constructor throws this for a
            // malformed path (empty segment from an internal "//", missing
            // leading "/", trailing "/") when typeName itself is used to
            // probe a category path, e.g. via dtm.getDataType("/" + typeName)
            // below. Confirmed live 2026-07-26: this leaked through every
            // caller's generic outer catch as a raw, unhelpful "Error
            // processing request: Paths must have non-empty elements" --
            // every one of this method's 18 call sites already treats a
            // null return as "type not found" with its own clear message,
            // so folding a malformed name into that same path is strictly
            // more useful than exposing Ghidra's internal path-validation
            // wording as if it were a generic request-processing failure.
            Msg.error(ServiceUtils.class,
                    "Invalid type name (malformed path segment): " + typeName + " -- " + e.getMessage());
            return null;
        }
    }

    private static DataType resolveDataTypeInternal(DataTypeManager dtm, String typeName) {
        if (typeName == null || typeName.isBlank()) return null;
        typeName = typeName.trim();
        if (typeName.equals("undefined") || typeName.equals("undefined1")) return Undefined1DataType.dataType;
        if (typeName.equals("undefined2")) return Undefined2DataType.dataType;
        if (typeName.equals("undefined4")) return Undefined4DataType.dataType;
        if (typeName.equals("undefined8")) return Undefined8DataType.dataType;
        // ZERO: Map common C type names to Ghidra built-in DataType instances
        DataType wellKnown = resolveWellKnownType(typeName);
        if (wellKnown != null) {
            Msg.info(ServiceUtils.class, "Resolved well-known type: " + typeName + " -> " + wellKnown.getName());
            return wellKnown.clone(dtm);
        }

        // FIRST: Try Ghidra builtin types in root category
        DataType builtinType = dtm.getDataType(typeName.startsWith("/") ? typeName : "/" + typeName);
        if (builtinType != null) {
            Msg.info(ServiceUtils.class, "Found builtin data type: " + builtinType.getPathName());
            return builtinType;
        }

        // SECOND: Try lowercase version of builtin types
        DataType builtinTypeLower = dtm.getDataType(typeName.startsWith("/") ? typeName.toLowerCase() : "/" + typeName.toLowerCase());
        if (builtinTypeLower != null) {
            Msg.info(ServiceUtils.class, "Found builtin data type (lowercase): " + builtinTypeLower.getPathName());
            return builtinTypeLower;
        }

        // THIRD: Search all categories as fallback
        DataType dataType = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dataType != null) {
            Msg.info(ServiceUtils.class, "Found data type in categories: " + dataType.getPathName());
            return dataType;
        }

        // Check for array syntax: "type[count]"
        if (typeName.contains("[") && typeName.endsWith("]")) {
            int bracketPos = typeName.indexOf('[');
            String baseTypeName = typeName.substring(0, bracketPos);
            int closingBracket = typeName.indexOf(']', bracketPos);
            String countStr = typeName.substring(bracketPos + 1, closingBracket);
            String remaining = typeName.substring(closingBracket + 1);

            try {
                int count = Integer.parseInt(countStr);
                DataType baseType = resolveDataTypeInternal(dtm, baseTypeName + remaining);

                if (baseType != null && count > 0) {
                    ArrayDataType arrayType = new ArrayDataType(baseType, count, baseType.getLength(), dtm);
                    Msg.info(ServiceUtils.class, "Auto-created array type: " + typeName +
                            " (base: " + baseType.getName() + ", count: " + count +
                            ", total size: " + arrayType.getLength() + " bytes)");
                    return arrayType;
                } else if (baseType == null) {
                    Msg.error(ServiceUtils.class, "Cannot create array: base type '" + baseTypeName + "' not found");
                    return null;
                }
            } catch (NumberFormatException e) {
                Msg.error(ServiceUtils.class, "Invalid array count in type: " + typeName);
                return null;
            }
        }

        // Check for C-style pointer types (type*)
        if (typeName.endsWith("*")) {
            String baseTypeName = typeName.substring(0, typeName.length() - 1).trim();

            if (baseTypeName.equals("void") || baseTypeName.isEmpty()) {
                Msg.info(ServiceUtils.class, "Creating void* pointer type");
                return new PointerDataType(VoidDataType.dataType, dtm);
            }

            DataType baseType = resolveDataTypeInternal(dtm, baseTypeName);
            if (baseType != null) {
                Msg.info(ServiceUtils.class, "Creating pointer type: " + typeName +
                        " (base: " + baseType.getName() + ")");
                return new PointerDataType(baseType, dtm);
            }

            Msg.warn(ServiceUtils.class, "Base type not found for " + typeName);
            return null;
        }

        // Check for Windows-style pointer types (PXXX)
        if (typeName.startsWith("P") && typeName.length() > 1) {
            String baseTypeName = typeName.substring(1);

            if (baseTypeName.equals("VOID")) {
                return new PointerDataType(dtm.getDataType("/void"));
            }

            DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
            if (baseType != null) {
                return new PointerDataType(baseType);
            }

            Msg.warn(ServiceUtils.class, "Base type not found for " + typeName + ", defaulting to void*");
            return new PointerDataType(dtm.getDataType("/void"));
        }

        // Handle common built-in types via DTM path lookup
        switch (typeName.toLowerCase()) {
            case "int":
            case "long":
                return dtm.getDataType("/int");
            case "uint":
            case "unsigned int":
            case "unsigned long":
            case "dword":
                return dtm.getDataType("/uint");
            case "short":
                return dtm.getDataType("/short");
            case "ushort":
            case "unsigned short":
            case "word":
                return dtm.getDataType("/ushort");
            case "char":
            case "byte":
                return dtm.getDataType("/char");
            case "uchar":
            case "unsigned char":
                return dtm.getDataType("/uchar");
            case "longlong":
            case "__int64":
                return dtm.getDataType("/longlong");
            case "ulonglong":
            case "unsigned __int64":
                return dtm.getDataType("/ulonglong");
            case "bool":
            case "boolean":
                return dtm.getDataType("/bool");
            case "float":
                return dtm.getDataType("/dword");
            case "double":
                return dtm.getDataType("/double");
            case "void":
                return dtm.getDataType("/void");
            default:
                DataType directType = dtm.getDataType("/" + typeName);
                if (directType != null) {
                    return directType;
                }
                Msg.error(ServiceUtils.class, "Unknown type: " + typeName);
                return null;
        }
    }

    /**
     * Find a data type by name in all categories/folders of the data type manager.
     */
    public static DataType findDataTypeByNameInAllCategories(DataTypeManager dtm, String typeName) {
        if (typeName == null || typeName.isBlank()) return null;
        if (typeName.contains("/")) return dtm.getDataType(typeName.startsWith("/") ? typeName : "/" + typeName);
        DataType result = searchByNameInAllCategories(dtm, typeName);
        if (result != null) {
            return result;
        }
        return searchByNameInAllCategories(dtm, typeName.toLowerCase());
    }

    /**
     * Resolve {@code name} to a {@link Structure}, or refuse with a fixed message.
     * Not-found: {@code Structure not found: X}. Wrong kind:
     * {@code Data type 'X' is not a structure}.
     */
    public static Structure requireStructure(DataTypeManager dtm, String name) {
        DataType dt = findDataTypeByNameInAllCategories(dtm, name);
        if (dt == null) {
            throw new Refusal("Structure not found: " + name);
        }
        if (!(dt instanceof Structure)) {
            throw new Refusal("Data type '" + name + "' is not a structure");
        }
        return (Structure) dt;
    }

    /**
     * Map a user-supplied calling convention onto one the program's compiler spec defines.
     * Accepts "default" and unprefixed aliases, so "cdecl" finds "__cdecl".
     */
    public static String resolveCallingConvention(Program program, String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Calling convention is required");
        }

        Set<String> names = new TreeSet<>();
        names.add(ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_default);
        for (ghidra.program.model.lang.PrototypeModel model : program.getCompilerSpec().getCallingConventions()) {
            names.add(model.getName());
        }

        String name = value.trim();
        if (names.contains(name)) {
            return name;
        }
        for (String candidate : names) {
            if (candidate.equalsIgnoreCase(name) || candidate.equalsIgnoreCase("__" + name)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException("Unsupported calling convention '" + name + "'; supported: " + names);
    }

    /**
     * Resolve {@code name} to an enum, or refuse with a fixed message.
     * Not-found: {@code Enumeration not found: X}. Wrong kind:
     * {@code Data type 'X' is not an enumeration}.
     */
    public static ghidra.program.model.data.Enum requireEnum(DataTypeManager dtm, String name) {
        DataType dt = findDataTypeByNameInAllCategories(dtm, name);
        if (dt == null) {
            throw new Refusal("Enumeration not found: " + name);
        }
        if (!(dt instanceof ghidra.program.model.data.Enum)) {
            throw new Refusal("Data type '" + name + "' is not an enumeration");
        }
        return (ghidra.program.model.data.Enum) dt;
    }

    /**
     * Search for a data type by name across all categories.
     */
    public static DataType searchByNameInAllCategories(DataTypeManager dtm, String name) {
        Iterator<DataType> allTypes = dtm.getAllDataTypes();
        while (allTypes.hasNext()) {
            DataType dt = allTypes.next();
            if (dt.getName().equals(name)) {
                return dt;
            }
            if (dt.getName().equalsIgnoreCase(name)) {
                return dt;
            }
        }
        return null;
    }
}
