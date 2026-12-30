package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One read that answers everything an agent asks about a function.
 *
 * <p>Reviewing a single function used to cost five round trips —
 * {@code decompile_function} + {@code get_function_variables} +
 * {@code get_function_callers} + {@code get_comment} + {@code get_function_xrefs} — and
 * every write forced the agent to re-read to see its effect. This endpoint collapses that
 * into one call backed by **one** decompilation, which matters because the plugin has no
 * decompiler cache across requests: two bundled reads composed from existing endpoints would
 * decompile the same function twice.
 *
 * <p>Within one call -- single or bulk -- every decompile, targets and call_context callers
 * alike, goes through one {@link RequestScopedDecompiler}: one {@code DecompInterface} for
 * the request (~238 ms to open, 5-10 ms per decompile after, #575) and one result per entry
 * point, so a caller shared by several targets is decompiled once.
 *
 * <p>It also carries {@code call_context} — a window of the caller's actual decompiled
 * source centred on the call, three lines by default, because the line that decides whether
 * the call happens and the line that consumes its result are usually the ones next to it.
 * That is the context a reader wants without paying for a separate read per caller, and it
 * costs one decompile per *unique* caller (~43 ms measured), so it is deduped and capped.
 * Widening the window costs nothing extra — the caller is already decompiled.
 *
 * <p>Deliberately excluded: completeness scoring. {@code /analyze_function_completeness}
 * decompiles again, and a second decompile would defeat the point of this endpoint. Call
 * that tool directly when a score is wanted.
 *
 * <p>Threading: the whole bundle is built on the calling HTTP worker thread with no
 * {@code threadingStrategy} wrapper, following {@link CommentService}. Both servers run
 * tool bodies on the request thread already; wrapping this in {@code executeRead} would
 * only hold the server-wide lock across several decompiles. Ghidra's program database is
 * safe for concurrent reads.
 *
 * @since 7.1.0
 */
public class FunctionBundleService {

    /** Bulk cap matches {@code decompile_function(functions=)} — one decompile budget per entry. */
    private static final int MAX_FUNCTIONS = 20;
    /** Widest call-site window. Past this a reader should just read the caller's bundle. */
    private static final int MAX_CALL_CONTEXT_LINES = 21;

    private final ProgramProvider programProvider;
    private final ThreadingStrategy threadingStrategy;
    private final FunctionService functionService;
    /** Opens the request's decompiler. A seam so a test can count how many one call opens. */
    private final java.util.function.Function<Program, DecompInterface> decompilerOpener;

    public FunctionBundleService(ProgramProvider programProvider,
            ThreadingStrategy threadingStrategy, FunctionService functionService) {
        this(programProvider, threadingStrategy, functionService,
            p -> ServiceUtils.createConfiguredDecompiler(p, FunctionFacts::configureDecompiler));
    }

    FunctionBundleService(ProgramProvider programProvider, ThreadingStrategy threadingStrategy,
            FunctionService functionService,
            java.util.function.Function<Program, DecompInterface> decompilerOpener) {
        this.programProvider = programProvider;
        this.threadingStrategy = threadingStrategy;
        this.functionService = functionService;
        this.decompilerOpener = decompilerOpener;
    }

    @McpTool(path = "/get_functions",
        description = "Everything about one or many functions in a single call. Pass "
            + "functions= as a comma-separated list of names or addresses for bulk mode "
            + "(up to 20); omit it and pass function=/name=/address= for one. Pass fields= "
            + "as a comma-separated subset to skip work you do not need — omitted or empty "
            + "returns everything. When the requested fields need no decompiled text (e.g. "
            + "fields=callers,callees,signature,labels,entry_point), the target function is "
            + "NOT decompiled (238 ms cold / 5–10 ms warm per function); decompiled_code, refs, and decompiler_symbols "
            + "(and call_context when enabled) pay that cost. Decompiled text renders pre "
            + "and EOL comments (// style), so comments written with set_comment type=pre or "
            + "type=eol are visible in the code; its default type, plate, shows only at the entry point, as the header comment. Replaces get_function_by_address, get_function_variables, "
            + "get_function_xrefs, decompile_function, and the former "
            + "get_function_callers/callees/labels/signature tools. Completeness scoring is "
            + "NOT included — call analyze_function_completeness for that. A bundle carrying "
            + "decompiled_code or call_context is stamped with language_id + variant (in bulk "
            + "mode, every entry), so the dialect that produced the C can be audited later; on "
            + "a processor whose variants load different SLEIGH decoders (PowerPC vs PowerPC "
            + "VLE, ARM v4 vs v8) it also carries variant_ambiguous + variant_candidates, "
            + "because the loader GUESSED that column and a wrong guess returns confident, "
            + "wrong C. Pass variant= to have that assumption checked rather than assumed: "
            + "naming a variant the program is not loaded under is refused.",
        category = "function", access = ToolAccess.READ_ONLY)
    public Response getFunctions(
            @Param(value = "function", paramType = Param.FUNCTION_REF, defaultValue = "",
                   description = "Single mode: function name or address (0x<hex> or "
                               + "<space>:<hex>). Ignored when functions= is set.") Function func,
            @Param(value = "functions", defaultValue = "",
                   description = "Bulk mode: comma-separated function references (names or "
                               + "addresses). When set, function= is ignored. Returns a map "
                               + "keyed by the reference asked for.") String functionsParam,
            @Param(value = "fields", defaultValue = "",
                   description = "Comma-separated subset: signature, classification, return_type, "
                               + "entry_point, body_start, body_end, decompiled_code, decompiler_symbols, "
                               + "plate_comment, comments, labels, tags, parameters, locals, callers, "
                               + "call_context, callees, xrefs, disassembly, jump_targets, refs (the absolute "
                               + "addresses the function uses: data references, the values of "
                               + "literal-pool words, and the memory the decompiled code reads and "
                               + "writes, so a register reached as base + offset is listed by its "
                               + "own address; a pool value is written value<word; asking for refs "
                               + "decompiles), line_map (one entry per line of decompiled_code: "
                               + "{line_number, address, comment_address, addresses}; addresses is "
                               + "every address the line's code covers, sorted, address the lowest of "
                               + "them; to comment on a line call set_comment with type=pre at its "
                               + "comment_address (the default plate type shows in the C only at the entry point, as the header comment), "
                               + "though Ghidra may still show the comment on a nearby line; "
                               + "comment_address is absent when no address of the line is inside the "
                               + "function's body, where the C would not show a comment; collect every "
                               + "address before the first comment, since each one shown adds a line "
                               + "and moves the line numbers after it; ask for comments too, because "
                               + "set_comment replaces a comment of the same type at that address "
                               + "without saying so; addresses is empty and the other two are absent for a line with no code of "
                               + "its own -- blank, a brace, a declaration, a rendered comment -- so "
                               + "use the nearest mapped line; asking for line_map decompiles, and it "
                               + "is returned ONLY when named here). "
                               + "Omit or leave empty for the full bundle, which is every field "
                               + "except line_map.") String fieldsParam,
            @Param(value = "include_call_context", defaultValue = "true",
                   description = "Include each caller's decompiled call-site line. Costs one "
                               + "decompilation per unique caller (~43ms); set false for the "
                               + "cheapest possible bundle. Ignored unless call_context is "
                               + "requested (explicitly or via an empty fields=).") boolean includeCallContext,
            @Param(value = "call_context_limit", defaultValue = "6",
                   description = "Maximum number of UNIQUE callers to decompile for call "
                               + "context.") int callContextLimit,
            @Param(value = "call_context_lines", defaultValue = "3",
                   aliases = {"call_context_window"},
                   description = "Lines of the caller's decompilation to return per call site, "
                               + "centred on the call. 1 is the call line alone; the default 3 "
                               + "adds the line above and below, which is usually where the "
                               + "guard and the use of the result live. Clamped to 1-21; costs "
                               + "no extra decompilation.") int callContextLines,
            @Param(value = "include_disasm", defaultValue = "false",
                   description = "Include the raw instruction listing. Off by default: it roughly "
                               + "doubles the payload and agents rarely read it.") boolean includeDisasm,
            @Param(value = "program", defaultValue = "") Program program,
            @Param(value = "variant", defaultValue = "",
                   description = "OPTIONAL assertion of the SLEIGH language variant you believe "
                               + "this program is loaded under (e.g. default, "
                               + "PowerISA-VLE-64-32addr, Cortex), or the full language id "
                               + "(PowerPC:BE:64:VLE-32addr). Omit it and the call proceeds, any "
                               + "decompiled_code or call_context labelled with whatever actually "
                               + "ran. Supply it and it is CHECKED, in single and bulk mode alike: "
                               + "naming a variant the program is not loaded under is refused "
                               + "rather than answered, because the decompiler decodes with the "
                               + "program's own language and cannot reinterpret the bytes under "
                               + "another one. get_language_metadata reports variant, "
                               + "available_variants and variant_ambiguous.") String variant) {

        // Ahead of the bulk dispatch and of any field selection. The caller volunteered a
        // belief about which dialect it is reading; if the program contradicts it, every
        // field this endpoint could return -- the C, the call sites, the locals the
        // decompiler named, the disassembly -- answers a different question than the one
        // asked. Checked in one place so functions= cannot be the unchecked way around it.
        Response variantReject = ServiceUtils.variantGate(program, variant);
        if (variantReject != null) return variantReject;

        Set<String> fields;
        try {
            fields = parseFields(fieldsParam);
            if (fields != null && fields.isEmpty()) {
                fields = null;
            }
        } catch (IllegalArgumentException e) {
            return ServiceUtils.fail(e);
        }

        final int ctxLimit = Math.max(0, callContextLimit);
        final int ctxLines = Math.clamp(callContextLines, 1, MAX_CALL_CONTEXT_LINES);
        final Set<String> resolvedFields = fields;

        // One decompiler for this whole call, opened on first use and disposed here, on the
        // request thread that used it.
        try (RequestScopedDecompiler decompiler = new RequestScopedDecompiler(
                () -> decompilerOpener.apply(program),
                FunctionService.NO_RETRY_DECOMPILE_TIMEOUT_SECONDS)) {
            if (functionsParam != null && !functionsParam.isBlank()) {
                return getFunctionsBulk(program, functionsParam, resolvedFields, includeCallContext,
                    ctxLimit, ctxLines, includeDisasm, decompiler);
            }

            if (func == null) {
                return Response.err("function name or address required (or pass functions= for bulk)");
            }

            try {
                return Response.ok(buildBundle(program, func, resolvedFields, includeCallContext,
                    ctxLimit, ctxLines, includeDisasm, decompiler));
            } catch (Exception e) {
                String msg = e.getMessage() != null ? e.getMessage() : e.toString();
                return Response.err("Failed to build bundle for " + func.getName() + ": " + msg);
            }
        }
    }

    private Response getFunctionsBulk(Program program, String functionsParam, Set<String> fields,
            boolean includeCallContext, int callContextLimit, int callContextLines,
            boolean includeDisasm, FunctionFacts.Decompiler decompiler) {
        List<String> refs = ServiceUtils.csvTokens(functionsParam);
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> functions = new LinkedHashMap<>();
        int requested = 0;
        int resolved = 0;

        for (String funcRef : refs) {
            if (requested >= MAX_FUNCTIONS) {
                break;
            }
            requested++;
            ServiceUtils.FunctionOrError lookup = ServiceUtils.getFunctionOrError(program, funcRef);
            if (lookup.hasError()) {
                functions.put(funcRef, new LinkedHashMap<>(Map.of("error", lookup.message())));
                continue;
            }
            Function func = lookup.function();
            try {
                functions.put(funcRef, buildBundle(program, func, fields, includeCallContext,
                    callContextLimit, callContextLines, includeDisasm, decompiler));
                resolved++;
            } catch (Exception e) {
                String msg = e.getMessage() != null ? e.getMessage() : e.toString();
                Map<String, Object> err = new LinkedHashMap<>();
                err.put("error", "Failed to build bundle for " + func.getName() + ": " + msg);
                functions.put(funcRef, err);
            }
        }

        if (requested == 0) {
            return Response.err("functions parameter is required for bulk mode");
        }

        out.put("functions", functions);
        out.put("count", resolved);
        out.put("requested", requested);
        if (refs.size() > MAX_FUNCTIONS || requested > MAX_FUNCTIONS) {
            out.put("truncated", true);
            out.put("max_functions", MAX_FUNCTIONS);
        }
        return Response.ok(out);
    }

    private static Set<String> parseFields(String fieldsParam) {
        if (fieldsParam == null || fieldsParam.isBlank()) {
            return null;
        }
        Set<String> fields = new LinkedHashSet<>();
        for (String token : ServiceUtils.csvTokens(fieldsParam)) {
            String lower = token.toLowerCase();
            if (!FunctionFacts.FIELDS.contains(lower)) {
                throw new IllegalArgumentException("Unknown field: " + token
                    + ". Valid fields: " + String.join(", ", FunctionFacts.FIELDS));
            }
            fields.add(lower);
        }
        return fields.isEmpty() ? null : fields;
    }

    private Map<String, Object> buildBundle(Program program, Function func,
            Set<String> fields, boolean includeCallContext, int callContextLimit,
            int callContextLines, boolean includeDisasm, FunctionFacts.Decompiler decompiler) {
        return FunctionFacts.build(program, func,
            new FunctionFacts.Options(fields, includeCallContext, callContextLimit, callContextLines,
                includeDisasm),
            decompiler);
    }

    /** Whether a {@code fields=} subset pays for target decompilation. */
    public static boolean requiresTargetDecompile(Set<String> fields) {
        return FunctionFacts.requiresTargetDecompile(fields);
    }
}
