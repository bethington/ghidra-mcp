package com.xebyte.core;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.PointerType;
import ghidra.program.model.data.ComponentOffsetSettingsDefinition;
import ghidra.program.database.data.PointerTypedefInspector;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.InvalidInputException;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Service for function-related operations: decompilation, renaming, prototype management,
 * variable typing, and function creation/deletion.
 * Extracted from GhidraMCPPlugin as part of v4.0.0 refactor.
 */
@McpToolGroup(value = "function", description = "Decompile, rename, prototype, variables, batch rename, create/delete functions")
public class FunctionService {

    private static final int DECOMPILE_TIMEOUT_SECONDS = 60;  // Increased from 30s to 60s for large functions

    /** Matches any of the five Windows calling-convention keywords. */
    private static final Pattern CALLING_CONV_PATTERN = Pattern.compile(
            "\\b(__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall)\\b");

    // Shorter cap for the no-retry scoring/analysis path. Chosen so that
    // handlers with up to 4 sequential no-retry decompiles (e.g.
    // /analyze_for_documentation -> nested
    // /analyze_function_completeness -> validateParameterTypeQuality fallback)
    // still finish under the 60s client-side HTTP timeout:
    //   4 * 12s = 48s < 60s client timeout. Pathological functions that
    //   need >12s are treated as "too complex to score" — an acceptable
    //   trade since they also pin the HTTP thread pool under any longer cap.
    //   Package-private so /get_functions' request-scoped decompiler uses the same cap.
    static final int NO_RETRY_DECOMPILE_TIMEOUT_SECONDS = 12;

    private final ProgramProvider programProvider;
    private final ThreadingStrategy threadingStrategy;

    public FunctionService(ProgramProvider programProvider, ThreadingStrategy threadingStrategy) {
        this.programProvider = programProvider;
        this.threadingStrategy = threadingStrategy;
    }

    // ========================================================================
    // Inner classes
    // ========================================================================

    /**
     * Class to hold the result of a prototype setting operation.
     */
    public static class PrototypeResult {
        private final boolean success;
        private final String errorMessage;

        public PrototypeResult(boolean success, String errorMessage) {
            this.success = success;
            this.errorMessage = errorMessage;
        }

        public boolean isSuccess() {
            return success;
        }

        public String getErrorMessage() {
            return errorMessage;
        }
    }

    static record NoReturnUpdateResult(
            boolean functionNoReturn,
            boolean terminalNoReturn) {
    }

    private record ForceDecompileOutcome(
            boolean success,
            String errorMessage,
            String functionName,
            String decompiledCode) {
    }

    // ========================================================================
    // Decompilation methods
    // ========================================================================

    /**
     * Decompile a function and return the results (with retry logic).
     */
    public DecompileResults decompileFunction(Function func, Program program) {
        return decompileFunctionWithRetry(func, program, 3);  // 3 retries for stability
    }

    /**
     * Single-attempt decompile with no retry escalation. For scoring/analysis
     * code paths where a clean miss is fine and we cannot afford the 60→120→180s
     * escalation of the retry wrapper (which leaked DecompInterface contexts
     * when abandoned by upstream timeouts). Worst case:
     * {@link #NO_RETRY_DECOMPILE_TIMEOUT_SECONDS} per call, sized so that
     * handlers with up to 4 sequential calls still finish under the 60s client
     * timeout. No retry.
     */
    public DecompileResults decompileFunctionNoRetry(Function func, Program program) {
        return decompileFunctionNoRetry(func, program, null);
    }

    /** As above, with a hook to adjust decompiler options for this call only. */
    public DecompileResults decompileFunctionNoRetry(Function func, Program program,
            java.util.function.Consumer<ghidra.app.decompiler.DecompileOptions> tune) {
        return attemptDecompileNoRetry(func, program, tune).results();
    }

    /**
     * One single-attempt decompile and, when it produced nothing, why.
     *
     * <p>{@code results} is exactly what {@link #decompileFunctionNoRetry} returns.
     * {@code failure} is non-null only when no results exist at all -- the native
     * decompiler failed to initialise ({@link DecompilerInitException}) or the call
     * threw -- which {@code decompileFunctionNoRetry}'s bare {@code null} cannot say.
     */
    public record DecompileAttempt(DecompileResults results, String failure) {
        /** Whether the decompile completed. */
        public boolean completed() {
            return results != null && results.decompileCompleted();
        }

        /**
         * Why the decompile produced no code: the init/exception failure when there is one,
         * else the decompiler's own words via {@link FunctionFacts#decompileError}.
         */
        public String failureReason() {
            return failure != null ? failure : FunctionFacts.decompileError(results);
        }
    }

    /** {@link #attemptDecompileNoRetry(Function, Program, java.util.function.Consumer)} with default options. */
    public DecompileAttempt attemptDecompileNoRetry(Function func, Program program) {
        return attemptDecompileNoRetry(func, program, null);
    }

    /** As {@link #decompileFunctionNoRetry}, keeping the failure reason (#654). */
    public DecompileAttempt attemptDecompileNoRetry(Function func, Program program,
            java.util.function.Consumer<ghidra.app.decompiler.DecompileOptions> tune) {
        DecompInterface decomp = null;
        try {
            decomp = ServiceUtils.createConfiguredDecompiler(program, tune);
            return new DecompileAttempt(
                decomp.decompileFunction(func, NO_RETRY_DECOMPILE_TIMEOUT_SECONDS, new ConsoleTaskMonitor()),
                null);
        } catch (Exception e) {
            String msg = ServiceUtils.failureMessage(e);
            Msg.warn(this, "Single-attempt decompile failed for " + func.getName() + ": " + msg);
            return new DecompileAttempt(null, msg);
        } finally {
            if (decomp != null) {
                try { decomp.dispose(); } catch (Exception ignored) {}
            }
        }
    }

    /**
     * Decompile function with retry logic for stability (FIX #3).
     * Complex functions with SEH + alloca may fail initially but succeed on retry.
     * @param func Function to decompile
     * @param program Current program
     * @param maxRetries Maximum number of retry attempts
     * @return Decompilation results or null if all retries exhausted
     */
    public DecompileResults decompileFunctionWithRetry(Function func, Program program, int maxRetries) {
        DecompInterface decomp = null;

        for (int attempt = 1; attempt <= maxRetries; attempt++) {
            try {
                decomp = ServiceUtils.createConfiguredDecompiler(program);

                // On retry attempts, flush cache first and increase timeout
                if (attempt > 1) {
                    Msg.info(this, "Decompilation attempt " + attempt + " for function " + func.getName());
                    decomp.flushCache();

                    // Increase timeout on retries for complex functions
                    int timeoutSecs = DECOMPILE_TIMEOUT_SECONDS * attempt;
                    DecompileResults results = decomp.decompileFunction(func, timeoutSecs, new ConsoleTaskMonitor());

                    if (results != null && results.decompileCompleted()) {
                        Msg.info(this, "Decompilation succeeded on attempt " + attempt);
                        return results;
                    }

                    String errorMsg = (results != null) ? results.getErrorMessage() : "Unknown error";
                    Msg.warn(this, "Decompilation attempt " + attempt + " failed: " + errorMsg);
                } else {
                    // First attempt - use normal timeout
                    DecompileResults results = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_SECONDS, new ConsoleTaskMonitor());

                    if (results != null && results.decompileCompleted()) {
                        return results;
                    }

                    String errorMsg = (results != null) ? results.getErrorMessage() : "Unknown error";
                    Msg.warn(this, "Decompilation attempt " + attempt + " failed: " + errorMsg);
                }

            } catch (DecompilerInitException e) {
                // A decompiler that cannot start will not start on the next attempt either;
                // retrying would only spawn the same doomed process twice more (#654).
                Msg.error(this, e.getMessage());
                return null;
            } catch (Exception e) {
                Msg.warn(this, "Decompilation attempt " + attempt + " threw exception: " + e.getMessage());
            } finally {
                if (decomp != null) {
                    decomp.dispose();
                    decomp = null;
                }
            }

            // Small delay between retries to allow Ghidra to stabilize
            if (attempt < maxRetries) {
                try {
                    Thread.sleep(100);  // 100ms delay
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        Msg.error(this, "Could not decompile function after " + maxRetries + " attempts: " + func.getName());
        return null;
    }

    /**
     * Force a fresh decompilation of a function (flushing cached results).
     */
    @McpTool(path = "/force_decompile", description = "Force decompiler cache refresh for function. Stamped with language_id + variant like get_functions' decompiled_code, and carries variant_ambiguous on a processor offering more than one SLEIGH decoder — a cache flush re-runs the SAME language, so a wrong variant simply re-derives the same wrong C rather than fixing it. Pass variant= to assert which dialect you believe you are reading; naming one the program is not loaded under is refused. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.READ_ONLY)
    public Response forceDecompile(
            @Param(value = "function", paramType = Param.FUNCTION_REF,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "program", defaultValue = "") Program program,
            @Param(value = "variant", defaultValue = "",
                   description = "OPTIONAL assertion of the SLEIGH language variant you believe this program is loaded under (e.g. default, PowerISA-VLE-64-32addr, Cortex), or the full language id (PowerPC:BE:64:VLE-32addr). Omit it and the decompile proceeds, labelled with whatever actually ran. Supply it and it is CHECKED: naming a variant the program is not loaded under is refused rather than answered, because flushing the decompiler cache re-runs the program's own language and cannot reinterpret the bytes under another one. get_language_metadata reports variant, available_variants and variant_ambiguous.") String variant) {

        // The same check get_functions runs, and like it this fires only on a variant
        // the caller named that the program contradicts. This endpoint is reached for
        // when ordinary decompile output looks wrong, which is the moment a caller is
        // most likely to be staring at wrong-variant C and treating it as a stale-cache
        // problem -- so a mismatch here is worth catching more than anywhere else.
        Response variantReject = ServiceUtils.variantGate(program, variant);
        if (variantReject != null) return variantReject;


        ForceDecompileOutcome outcome;
        try {
            outcome = threadingStrategy.executeRead(() -> {
                try {
                    // Create new decompiler interface
                    DecompInterface decompiler = ServiceUtils.createConfiguredDecompiler(program);

                    try {
                        // Flush cached results to force fresh decompilation
                        decompiler.flushCache();
                        DecompileResults results = decompiler.decompileFunction(func, DECOMPILE_TIMEOUT_SECONDS, new ConsoleTaskMonitor());

                        if (results == null || !results.decompileCompleted()) {
                            String errorMsg = results != null ? results.getErrorMessage() : "Unknown error";
                            String message = "Decompilation did not complete for function " + func.getName();
                            if (errorMsg != null && !errorMsg.isEmpty()) {
                                message += ". Reason: " + errorMsg;
                            }
                            return new ForceDecompileOutcome(false, message, null, null);
                        }

                        // Check if decompiled function is null (can happen even when decompileCompleted returns true)
                        if (results.getDecompiledFunction() == null) {
                            return new ForceDecompileOutcome(false,
                                    "Decompiler completed but returned null decompiled function for "
                                    + func.getName() + ". This can happen with functions that have: "
                                    + "invalid control flow or unreachable code; large NOP sleds or padding; "
                                    + "external calls to unknown addresses; stack frame issues. "
                                    + "Consider using disassemble_function() instead for this function.",
                                    null, null);
                        }

                        Msg.info(this, "Forced decompilation for function: " + func.getName());
                        return new ForceDecompileOutcome(true, null, func.getName(),
                                results.getDecompiledFunction().getC());

                    } finally {
                        decompiler.dispose();
                    }

                } catch (Throwable e) {
                    String msg = ServiceUtils.failureMessage(e);
                    Msg.error(this, "Error forcing decompilation", e);
                    return new ForceDecompileOutcome(false, msg, null, null);
                }
            });
        } catch (Throwable e) {
            String msg = ServiceUtils.failureMessage(e);
            Msg.error(this, "Force decompile failed", e);
            outcome = new ForceDecompileOutcome(false, "Write failed: " + msg, null, null);
        }

        if (!outcome.success()) {
            return Response.err(outcome.errorMessage() != null ? outcome.errorMessage() : "Unknown failure");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "success");
        out.put("address", func.getEntryPoint().toString(false));
        out.put("name", outcome.functionName());
        // The dialect that produced the code travels with it. Pseudocode with no
        // record of the variant that decoded it cannot be audited after the fact,
        // which is how a VLE-as-classic-PowerPC mistake survives review.
        ServiceUtils.putLanguageSelection(out, program);
        out.put("decompiled", outcome.decompiledCode());
        return Response.ok(out);
    }



    // ========================================================================
    // Disassembly
    // ========================================================================

    /**
     * Get assembly code for a function.
     */
    @McpTool(path = "/disassemble_function", description = "Get assembly listing of function. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution. When Ghidra's stored function body is degenerate (body_end == body_start, which would truncate the listing to a single instruction), the listing is instead bounded by the next function or the containing memory block and the response adds body_degenerate=true, bounded_by (next_function | memory_block | function_body) and a warning; do not trust this function's stored extent in that case.", category = "function", access = ToolAccess.READ_ONLY)
    public Response disassembleFunction(
            @Param(value = "address", paramType = Param.FUNCTION_REF,
                   description = "Function name or any address within the function. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "program", defaultValue = "") Program program) {
        if (func == null) return Response.err("address is required");

        try {

            StringBuilder sb = new StringBuilder();
            Listing listing = program.getListing();
            Address start = func.getEntryPoint();
            Address end = func.getBody().getMaxAddress();

            // A DEGENERATE BODY IS NOT A ONE-INSTRUCTION FUNCTION.
            //
            // Ghidra's boundary analysis fails on a measured fraction of these
            // binaries and records body_end == body_start. `end` is then the
            // entry point itself, the loop below emits exactly ONE instruction
            // and stops, and nothing in the response says so. Measured
            // 2026-08-11 against a 32-bit launcher EXE: 8 of 24 launcher functions, 7 of
            // them returning a single instruction -- IsFieldSeparator is 44
            // bytes and answered with `MOV EAX,[0x0040cf30]`, count 1.
            //
            // That is the same defect already known to corrupt manifests
            // (extent 1 scoring a vacuous 1-byte "match"), reaching a second
            // victim. It is worse here, because a truncated listing is shaped
            // exactly like a complete one: a caller cannot tell "the function
            // ends here" from "I stopped looking", so it reads a fragment as
            // the whole function and reasons from it.
            //
            // The decompiler does not have this problem -- it re-derives flow
            // from the entry point rather than trusting the stored body -- so
            // the information is there; only this path was throwing it away.
            // The bound is the next function's entry -- what the listing
            // itself uses to separate one function from the next -- clamped to
            // the containing memory block. See below for why the clamp is not
            // optional.
            boolean degenerateBody = isDegenerateBody(func, listing);
            String boundedBy = "function_body";
            if (degenerateBody) {
                // Two candidate bounds, and the TIGHTER of the two wins.
                //
                // The next function's entry is the obvious one, but it is not
                // sufficient by itself: the function iterator walks the whole
                // program in address order, so for the last function in a
                // block the "next function" can sit in a DIFFERENT block --
                // or, on a program with several address spaces, in a different
                // space entirely, where compareTo() orders by space id first
                // and the resulting bound is meaningless. Clamping to the
                // memory block that contains the entry point keeps the listing
                // inside that block in every one of those cases.
                MemoryBlock block = program.getMemory().getBlock(start);
                Address blockEnd = (block != null) ? block.getEnd() : null;

                // FunctionManager has no getFunctionAfter(); the iterator
                // starts AT this function, so skip anything at or before our
                // own entry point. Entry points are unique, so the first
                // candidate strictly greater than ours IS the next function.
                Address nextEntry = null;
                FunctionIterator after =
                        program.getFunctionManager().getFunctions(start, true);
                while (after.hasNext()) {
                    Address cand = after.next().getEntryPoint();
                    if (cand == null) continue;
                    if (!cand.getAddressSpace().equals(start.getAddressSpace())) {
                        // The ordered walk has left our space (external
                        // functions live in one of their own). Nothing past
                        // that point can bound us.
                        if (cand.compareTo(start) > 0) break;
                        continue;
                    }
                    if (cand.compareTo(start) > 0) {
                        nextEntry = cand;
                        break;
                    }
                }

                Address limit = null;
                if (nextEntry != null) {
                    // `end` is inclusive, so stop one address short of the
                    // next function's entry.
                    limit = nextEntry.previous();
                    boundedBy = "next_function";
                }
                if (blockEnd != null && (limit == null || blockEnd.compareTo(limit) < 0)) {
                    limit = blockEnd;
                    boundedBy = "memory_block";
                }
                if (limit != null && limit.compareTo(start) >= 0) {
                    end = limit;
                } else {
                    // Neither bound is usable. Say so rather than inventing
                    // one: the listing degrades to Ghidra's own answer, but
                    // the caller still learns the extent is untrustworthy.
                    end = start;
                    boundedBy = "function_body";
                }
            }

            List<Map<String, Object>> instructions_out = new ArrayList<>();
            InstructionIterator instructions = listing.getInstructions(start, true);
            while (instructions.hasNext()) {
                Instruction instr = instructions.next();
                if (instr.getAddress().compareTo(end) > 0) {
                    break; // Stop if we've gone past the end of the function
                }
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());

                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("address", instr.getAddress().toString(false));
                entry.put("instruction", instr.toString());
                if (comment != null && !comment.isEmpty()) {
                    entry.put("comment", comment);
                }
                instructions_out.add(entry);
            }

            if (!degenerateBody) {
                return ServiceUtils.listed("instructions", instructions_out);
            }

            // Bounded by the NEXT function (or by the block end), so the tail
            // carries whatever alignment fill the linker put between them.
            // That is not part of this function and including it would make
            // the listing disagree with any byte-level measurement of the
            // same function.
            //
            // Only NOP/INT3 need trimming. Undefined filler needs none:
            // getInstructions() yields Instruction code units ONLY, so the
            // undefined bytes that the Ghidra listing renders as `??` are Data
            // and never reach this list in the first place. The instruction at
            // the entry point is never trimmed -- a function whose only
            // visible instruction is padding-shaped is still better reported
            // as that instruction than as an empty listing.
            int last = instructions_out.size() - 1;
            while (last >= 1) {
                String text = String.valueOf(
                        instructions_out.get(last).get("instruction")).trim();
                if (isAlignmentFill(text)) {
                    instructions_out.remove(last);
                    last--;
                } else {
                    break;
                }
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("instructions", instructions_out);
            out.put("count", instructions_out.size());
            // Say it, rather than quietly producing a better answer. A caller
            // that cached the old one-instruction result, or that cross-checks
            // this against get_function_by_address's body_start/body_end,
            // needs to know why they disagree -- and a caller measuring bytes
            // must not trust this function's stored extent either.
            out.put("body_degenerate", true);
            out.put("bounded_by", boundedBy);
            out.put("warning",
                    "This function's stored body is degenerate (body_end == "
                  + "body_start), so Ghidra's own boundary would have returned "
                  + "a single instruction. The listing above was bounded by the "
                  + boundedBy + " instead and is the real code at this address. "
                  + "Anything relying on this function's stored extent -- "
                  + "including a byte-for-byte comparison -- is unreliable "
                  + "here; re-derive the extent rather than trusting it.");
            return Response.ok(out);
        } catch (Exception e) {
            return Response.err("Error disassembling function: " + ServiceUtils.failureMessage(e));
        }
    }



    /**
     * True when a function's stored body cannot be the whole function.
     *
     * <p>The measured defect is {@code body_end == body_start} -- a body of a
     * single address. But "one address" is NOT by itself proof of breakage:
     * a one-byte function is a real thing (an empty {@code __cdecl} compiles
     * to a bare {@code RET}), and flagging those would attach a degeneracy
     * warning to a listing that was already correct. The discriminator is
     * whether the body reaches the end of its OWN FIRST INSTRUCTION. A body
     * that stops short of that is broken by construction, whatever the
     * architecture's instruction lengths look like.
     *
     * <p>Compared by address rather than by {@code getLength()} on purpose:
     * {@code getNumAddresses()} counts addressable units and
     * {@code getLength()} counts bytes, which are the same number only when
     * the addressable unit is one byte.
     *
     * <p>Deliberately anchored to the measured population: a body of more than
     * one address is left alone even if it also looks short. Widening the net
     * would change the response shape for cases nobody has measured.
     */
    public static boolean isDegenerateBody(Function func, Listing listing) {
        AddressSetView body = func.getBody();
        Address bodyEnd = body.getMaxAddress();
        if (bodyEnd == null) {
            return true; // empty body: getMaxAddress() would have NPE'd the loop
        }
        if (body.getNumAddresses() > 1) {
            return false;
        }
        Instruction first = listing.getInstructionAt(func.getEntryPoint());
        if (first == null) {
            return true; // one address and not even an instruction on it
        }
        return bodyEnd.compareTo(first.getMaxAddress()) < 0;
    }

    /**
     * True for the inter-function alignment fill emitted by linkers.
     *
     * <p>Matched on the whole mnemonic, not a bare {@code startsWith}, so a
     * future mnemonic that merely begins with these letters cannot be eaten.
     * The trailing-space forms keep the multi-byte NOP encodings that Ghidra
     * renders with operands (e.g. {@code NOP dword ptr [EAX + EAX*0x1]}).
     */
    public static boolean isAlignmentFill(String text) {
        if (text == null) return false;
        return text.equals("NOP") || text.startsWith("NOP ")
            || text.equals("INT3") || text.startsWith("INT3 ");
    }

    // ========================================================================
    // Function lookup
    // ========================================================================

    /**
     * Get function by address.
     * Agent-visible surface is {@code /get_functions?fields=signature,entry_point,body_start,body_end}.
     */
    public Response getFunctionByAddress(
            @Param(value = "function", paramType = Param.FUNCTION_REF,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "program", defaultValue = "") Program program) {
        

        try {
            
Map<String, Object> out = new LinkedHashMap<>();
            out.put("name", func.getName());
            out.put("address", func.getEntryPoint().toString(false));
            out.put("signature", func.getSignature().getPrototypeString());
            out.put("entry_point", func.getEntryPoint().toString(false));
            out.put("body_start", func.getBody().getMinAddress().toString(false));
            out.put("body_end", func.getBody().getMaxAddress().toString(false));
            return Response.ok(out);
        } catch (Exception e) {
            return Response.err("Error getting function: " + ServiceUtils.failureMessage(e));
        }
    }

    // ========================================================================
    // Rename methods
    // ========================================================================

    /**
     * Rename a variable in a function.
     */
    // rename_variable merged into rename_variables in 7.0.0; kept as an internal helper
    // (still used by the headless dispatcher). Callers pass variable_renames=[{old,new}].
    public Response renameVariableInFunction(
            @Param(value = "function_name", source = ParamSource.BODY, aliases = {"functionName"}, defaultValue = "") String functionName,
            @Param(value = "function_address", paramType = "address", source = ParamSource.BODY, defaultValue = "") String functionAddress,
            @Param(value = "old_variable_name", source = ParamSource.BODY, aliases = {"oldName"}) String oldVarName,
            @Param(value = "new_variable_name", source = ParamSource.BODY, aliases = {"newName"}) String newVarName,
            @Param(value = "program", defaultValue = "") Program program) {
        if ((functionName == null || functionName.isEmpty()) && (functionAddress == null || functionAddress.isEmpty())) {
            return Response.err("Function name or address is required");
        }

        DecompInterface decomp = ServiceUtils.createConfiguredDecompiler(program);
        try {
            String functionRef = (functionAddress != null && !functionAddress.isEmpty()) ? functionAddress : functionName;
            ServiceUtils.FunctionOrError funcLookup = ServiceUtils.getFunctionOrError(program, functionRef);
            if (funcLookup.hasError()) return funcLookup.error();
            Function func = funcLookup.function();

            DecompileResults result = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_SECONDS, new ConsoleTaskMonitor());
            if (result == null || !result.decompileCompleted()) {
                return Response.err("Decompilation failed");
            }

            HighFunction highFunction = result.getHighFunction();
            if (highFunction == null) {
                return Response.err("Decompilation failed (no high function)");
            }

            LocalSymbolMap localSymbolMap = highFunction.getLocalSymbolMap();
            if (localSymbolMap == null) {
                return Response.err("Decompilation failed (no local symbol map)");
            }

            HighSymbol highSymbol = null;
            Iterator<HighSymbol> symbols = localSymbolMap.getSymbols();
            while (symbols.hasNext()) {
                HighSymbol symbol = symbols.next();
                String symbolName = symbol.getName();

                if (symbolName.equals(oldVarName)) {
                    highSymbol = symbol;
                }
                if (symbolName.equals(newVarName)) {
                    return Response.err("A variable with name '" + newVarName + "' already exists in this function");
                }
            }

            if (highSymbol == null) {
                return Response.err("Variable not found: " + oldVarName);
            }

            boolean commitRequired = checkFullCommit(highSymbol, highFunction);

            final HighSymbol finalHighSymbol = highSymbol;
            final HighFunction finalHighFunction = highFunction;
            final Function finalFunction = func;
            boolean renamed = threadingStrategy.executeWrite(program, "Rename variable", () -> {
                if (commitRequired) {
                    HighFunctionDBUtil.commitParamsToDatabase(finalHighFunction, false,
                        ReturnCommitOption.NO_COMMIT, finalFunction.getSignatureSource());
                }
                HighFunctionDBUtil.updateDBVariable(
                    finalHighSymbol,
                    newVarName,
                    null,
                    SourceType.USER_DEFINED
                );
                return true;
            });

            if (renamed) {
                String varType = finalHighSymbol.getDataType().getName();
                String hungarianWarning = NamingConventions.validateHungarianPrefix(newVarName, varType);
                List<String> warnings = hungarianWarning != null ? List.of(hungarianWarning) : List.of();
                return Response.successWithWarnings("Variable renamed", warnings);
            }
        } catch (Exception e) {
            Msg.error(this, "Rename failed: " + ServiceUtils.failureMessage(e), e);
            return ServiceUtils.fail("Rename", e);
        } finally {
            decomp.dispose();
        }
        return Response.err("Failed to rename variable");
    }

    /**
     * Copied from AbstractDecompilerAction.checkFullCommit, it's protected.
     * Compare the given HighFunction's idea of the prototype with the Function's idea.
     * Return true if there is a difference. If a specific symbol is being changed,
     * it can be passed in to check whether or not the prototype is being affected.
     * @param highSymbol (if not null) is the symbol being modified
     * @param hfunction is the given HighFunction
     * @return true if there is a difference (and a full commit is required)
     */
    public static boolean checkFullCommit(HighSymbol highSymbol, HighFunction hfunction) {
        if (highSymbol != null && !highSymbol.isParameter()) {
            return false;
        }
        Function function = hfunction.getFunction();
        Parameter[] parameters = function.getParameters();
        LocalSymbolMap localSymbolMap = hfunction.getLocalSymbolMap();
        int numParams = localSymbolMap.getNumParams();
        if (numParams != parameters.length) {
            return true;
        }

        for (int i = 0; i < numParams; i++) {
            HighSymbol param = localSymbolMap.getParamSymbol(i);
            if (param.getCategoryIndex() != i) {
                return true;
            }
            VariableStorage storage = param.getStorage();
            // Don't compare using the equals method so that DynamicVariableStorage can match
            if (0 != storage.compareTo(parameters[i].getVariableStorage())) {
                return true;
            }
        }

        return false;
    }

    /**
     * Rename a function by its address.
     */
    @McpTool(path = "/rename_function", method = "POST", description = "Rename a function identified by name OR address. Enforces naming quality with an optional strict_mode override; token-subset similarity is advisory only. Replaces rename_function_by_address.", category = "function", access = ToolAccess.WRITE)
    public Response renameFunctionByAddress(
            @Param(value = "old_name", source = ParamSource.BODY, defaultValue = "",
                   aliases = {"function_address", "function", "oldName"},
                   description = "Function name or address to rename. Address accepts 0x<hex> or "
                               + "<space>:<hex> (e.g., mem:1000, code:ff00); a plain name resolves by exact "
                               + "function name, and Class::Method by its namespaces.") Function targetFunc,
            @Param(value = "new_name", source = ParamSource.BODY, defaultValue = "",
                   description = "New function name in PascalCase, verb first: GetPlayerHealth, not "
                               + "get_player_health and not PlayerHealth. An UPPERCASE module prefix is "
                               + "allowed and validated separately (MODULE_GetValue). The quality "
                               + "gate rejects a vague verb carrying fewer than two specifier tokens "
                               + "(ProcessData), a single-token name (Get), a weak-noun-only name "
                               + "(GetInfo). Token-subset similarity to another function within the same "
                               + "module prefix produces only an advisory warning, never a rejection. "
                               + "strict_mode=warn downgrades naming-quality rejections to warnings. "
                               + "A qualified name (Namespace::Class::Method) is the full path: missing "
                               + "namespaces are created and the function moves there. A plain name keeps "
                               + "the function in its namespace; Global::Method moves it out.") String newName,
            @Param(value = "program", defaultValue = "") Program program,
            @Param(value = "strict_mode", source = ParamSource.BODY, defaultValue = "",
                   description = "Optional per-call override for naming enforcement: 'enforce' (reject "
                               + "low-quality names), 'warn' (write goes through with warnings), or 'off' "
                               + "(skip validation entirely). Omit to use the project/global setting.")
                    String strictModeArg,
            @Param(value = "renames", source = ParamSource.BODY, defaultValue = "[]", description = "Atomic multi-function renames: [{address,new_name},...]; uses the same naming gates as single mode") List<Map<String, String>> renames) {
        if (renames != null && !renames.isEmpty()) {
            return BatchOperations.run(program, threadingStrategy, "Rename functions", renames,
                item -> renameFunctionByAddress(batchItemFunction(program, item), item.get("new_name"), program, strictModeArg, List.of()));
        }

        if (targetFunc == null) {
            return Response.err("Function address or name is required");
        }

        if (newName == null || newName.isBlank()) {
            return Response.err("New function name is required");
        }

        // "Base::Hangar::LoadEntry" names the function LoadEntry in Base::Hangar (#737).
        FunctionName target;
        try {
            target = FunctionName.parse(program, newName);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        }
        String simpleName = target.simpleName();

        // Per-call strict_mode override. The AutoCloseable returned by
        // scopedRequestMode() clears the override on close — even if the
        // body throws — so it never leaks across HTTP requests.
        try (AutoCloseable ignored = NamingPolicy.getInstance().scopedRequestMode(strictModeArg)) {
        boolean enforceStrictNaming = NamingPolicy.getInstance().isStrictNamingEnforcement();
        List<String> enforcementWarnings = new ArrayList<>();

        // ---- Q1-Q5 validator gate (defense in depth) ----------------------
        // Hard-reject names that fail verb-tier specificity (Q2/Q4).
        // Token overlap alone cannot establish a semantic collision.
        // Auto-generated names are exempt — the model may
        // legitimately restore one in rare recovery flows.
        if (!ServiceUtils.isAutoGeneratedName(simpleName)) {
            // The whole path: a class says what CGame::Init initialises.
            NamingConventions.NameQualityResult quality =
                    NamingConventions.checkFunctionNameQuality(newName);
            if (!quality.ok) {
                Map<String, Object> rejection = nameQualityRejection(newName, quality);
                if (enforceStrictNaming) {
                    return Response.ok(rejection);
                }
                enforcementWarnings.add(disabledEnforcementWarning(rejection));
            }
            // Token-subset collision check against every function in the
            // program. Iteration is read-only and fast enough for in-line
            // execution even on 5k-function binaries.
            List<String> existingNames = new ArrayList<>();
            for (Function f : program.getFunctionManager().getFunctions(true)) {
                if (f == targetFunc) continue;
                String n = f.getName();
                if (n != null && !n.isEmpty()) existingNames.add(n);
            }
            String collidesWith =
                    NamingConventions.findTokenSubsetCollision(simpleName, existingNames);
            if (collidesWith != null) {
                enforcementWarnings.add("Advisory name similarity: '" + newName
                        + "' and '" + collidesWith + "' have overlapping token sets. "
                        + "This is not a symbol collision; shared tokens may describe related "
                        + "functions with distinct behavior. If the two really do the same thing, "
                        + "add a token that says how they differ (for example Broadcast, Local, "
                        + "ByIndex, ForPlayer or WithRetry).");
            }
            // ---- Function ID gate --------------------------------------
            // Refuse to bury an authoritative library identification under a
            // subsystem prefix. See NamingConventions.overridesFidName.
            String fidName = fidNameAt(program, targetFunc);
            if (NamingConventions.overridesFidName(simpleName, fidName)) {
                Map<String, Object> rejection = fidOverrideRejection(newName, fidName);
                if (enforceStrictNaming) {
                    return Response.ok(rejection);
                }
                enforcementWarnings.add(disabledEnforcementWarning(rejection));
            }
        }

        try {
            String text = threadingStrategy.executeWrite(program, "Rename function by address", () -> {
                String oldName = targetFunc.getName(target.qualified());
                target.applyTo(targetFunc);
                return "Success: Renamed function at " + targetFunc.getEntryPoint().toString(false)
                        + " from '" + oldName + "' to '" + newName + "'";
            });
            List<String> nameWarnings = new ArrayList<>(NamingConventions.validateFunctionName(simpleName, false));
            nameWarnings.addAll(enforcementWarnings);
            return Response.successWithWarnings(text, nameWarnings);
        } catch (Exception e) {
            Msg.error(this, "Rename function failed", e);
            return ServiceUtils.fail("Rename", e);
        }
        } catch (Exception e) {
            // try-with-resources close path: scopedRequestMode's close()
            // is declared on AutoCloseable so the compiler requires us to
            // handle a checked Exception here. Re-wrap as runtime since
            // none of the body throws checked exceptions.
            throw new RuntimeException(e);
        }
    }

    public Response renameFunctionByAddress(Function targetFunc, String newName, Program program, String strictModeArg) {
        return renameFunctionByAddress(targetFunc, newName, program, strictModeArg, List.of());
    }

    private static Function batchItemFunction(Program program, Map<String, String> item) {
        String reference = item.getOrDefault("address", item.get("old_name"));
        if (reference == null || reference.isBlank()) {
            throw new Refusal("Item requires address");
        }

        ServiceUtils.FunctionOrError found = ServiceUtils.getFunctionOrError(program, reference.trim());
        if (found.function() == null) {
            throw new Refusal(found.message());
        }
        return found.function();
    }


    /**
     * The library name Ghidra's Function ID analyzer recorded for this
     * function, or null if it never matched one.
     *
     * Read from the analysis BOOKMARK rather than the symbol, deliberately: the
     * bookmark survives a rename, so it still answers "what is this really?"
     * long after somebody has overwritten the name. That property is what makes
     * the contamination detectable at all.
     */
    private static String fidNameAt(Program program, Function function) {
        if (program == null || function == null) return null;
        try {
            for (Bookmark b : program.getBookmarkManager()
                    .getBookmarks(function.getEntryPoint())) {
                if (NamingConventions.FID_BOOKMARK_CATEGORY.equals(b.getCategory())) {
                    return NamingConventions.extractFidName(b.getComment());
                }
            }
        } catch (Exception e) {
            // A missing bookmark manager must never block a rename.
            Msg.debug(FunctionService.class, "FID bookmark lookup failed", e);
        }
        return null;
    }

    private static Map<String, Object> fidOverrideRejection(
            String rejectedName, String fidName) {
        return JsonHelper.mapOf(
                "status", "rejected",
                "error", "fid_override",
                "issue", "overrides_function_id",
                "rejected_name", rejectedName,
                "fid_name", fidName,
                "message", "Ghidra's Function ID analyzer identified this function as the "
                        + "library routine '" + fidName + "'. Renaming it to '" + rejectedName
                        + "' buries that identification under a subsystem prefix, and because "
                        + "names propagate across binaries by function hash, statically-linked "
                        + "library code mislabelled once spreads corpus-wide.",
                "suggestion", "Keep '" + fidName + "'. If a more readable form is wanted, add it "
                        + "as a secondary label instead of replacing the primary name. Pass "
                        + "strict_mode=warn to override deliberately."
        );
    }

    private static Map<String, Object> nameQualityRejection(
            String rejectedName, NamingConventions.NameQualityResult quality) {
        return JsonHelper.mapOf(
                "status", "rejected",
                "error", "name_quality",
                "issue", quality.issue,
                "rejected_name", rejectedName,
                "message", quality.message,
                "suggestion", quality.suggestion
        );
    }

    private static String disabledEnforcementWarning(Map<String, Object> rejection) {
        return "Strict naming enforcement disabled: would have rejected "
                + rejection.get("error") + "/" + rejection.get("issue") + " - "
                + rejection.get("message");
    }

    // ========================================================================
    // Prototype / Signature methods
    // ========================================================================

    /**
     * Extract the function-level calling convention (the token between the return type and
     * the function name) from a C prototype string.
     *
     * <p>Only the substring <em>before</em> the first {@code '('} is scanned so that
     * conventions embedded inside callback parameter types — e.g. the {@code __cdecl} in
     * {@code int __stdcall Foo(void (__cdecl *cb)(int))} — are left intact in the cleaned
     * prototype.
     *
     * @param prototype the raw C prototype string (may be empty or {@code null}-safe)
     * @return a two-element array {@code {convention, cleanedPrototype}} where
     *         {@code convention} is the matched keyword or {@code ""} if none was found,
     *         and {@code cleanedPrototype} has that single occurrence removed and whitespace
     *         normalised.
     */
    public static String[] extractCallingConvention(String prototype) {
        if (prototype == null || prototype.isEmpty()) {
            return new String[]{"", prototype == null ? "" : prototype};
        }
        // Only look at the part before the first '(' so callback-param conventions survive.
        int paren = prototype.indexOf('(');
        String head = paren >= 0 ? prototype.substring(0, paren) : prototype;
        Matcher m = CALLING_CONV_PATTERN.matcher(head);
        if (!m.find()) {
            return new String[]{"", prototype};
        }
        String cc = m.group(1);
        // Remove only this single occurrence from the head; leave the parameter list alone.
        String cleanedHead = head.substring(0, m.start()) + head.substring(m.end());
        String cleaned = paren >= 0 ? cleanedHead + prototype.substring(paren) : cleanedHead;
        return new String[]{cc, cleaned.replaceAll("\\s+", " ").trim()};
    }


    public PrototypeResult setFunctionPrototype(Function func, String prototype, String callingConvention, Program program) {
        // Input validation
        if (func == null) {
            return new PrototypeResult(false, "Function is required");
        }
        if (prototype == null || prototype.isEmpty()) {
            return new PrototypeResult(false, "Function prototype is required");
        }

        // v3.0.1 / v5.13.x: Extract inline calling convention from prototype string if present.
        // Handles cases like "void __cdecl MyFunc(int x)" -> prototype="void MyFunc(int x)", cc="__cdecl"
        // The helper only scans before the first '(' so conventions inside callback param types survive.
        String[] ccResult = extractCallingConvention(prototype);
        String cleanPrototype = ccResult[1];
        String resolvedConvention = (callingConvention != null && !callingConvention.isEmpty())
                ? callingConvention : ccResult[0];
        if (!ccResult[0].isEmpty()) {
            Msg.info(this, "Extracted calling convention '" + ccResult[0] + "' from prototype string");
        }
        final String finalPrototype = cleanPrototype;
        final String finalConvention = resolvedConvention;

        final StringBuilder errorMessage = new StringBuilder();
        boolean success = false;

        try {
            success = Boolean.TRUE.equals(threadingStrategy.executeWrite(program, "Set function prototype", () -> {
                if (!applyFunctionPrototype(program, func, finalPrototype, finalConvention, errorMessage)) {
                    // The prototype and the convention are one request: a failed step rolls back both.
                    throw new Refusal(errorMessage.toString());
                }
                return true;
            }));
        } catch (Refusal r) {
            // errorMessage already says why
        } catch (Exception e) {
            String msg = "set function prototype failed: " + ServiceUtils.failureMessage(e);
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }

        return new PrototypeResult(success, errorMessage.toString());
    }

    /**
     * Endpoint wrapper for setFunctionPrototype that converts PrototypeResult to Response.
     */
    @McpTool(path = "/set_function_prototype", method = "POST", description = "Set function prototype (return type, parameter types, calling convention) by address. NOTE: the function name in the prototype string does NOT rename a function that already has a name; call rename_function for that. A function still called FUN_<address> takes the prototype's name, and Namespace::Class::Method puts it in that namespace. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response setFunctionPrototypeEndpoint(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "prototype", source = ParamSource.BODY,
                   description = "Full C signature as one string, e.g. "
                               + "int __fastcall Foo(int nCount, char *pszName). The NAME in it is only "
                               + "used for a function still called FUN_<address>; to rename any other, call "
                               + "rename_function. A calling convention written here is only recognised before the "
                               + "first '(', so one inside a callback parameter type survives "
                               + "untouched.") String prototype,
            @Param(value = "calling_convention", source = ParamSource.BODY, defaultValue = "",
                   description = "Convention to apply — __cdecl, __stdcall, __fastcall, __thiscall and "
                               + "whatever else list_calling_conventions reports for this program's "
                               + "language. When set it OVERRIDES the convention written into the "
                               + "prototype string; omit to use whatever the prototype says.") String callingConvention,
            @Param(value = "program", defaultValue = "") Program program) {
        PrototypeResult result = setFunctionPrototype(func, prototype, callingConvention, program);
        if (result.isSuccess()) {
            List<String> warnings = new ArrayList<>();
            // Warn about __thiscall ECX auto-param limitation
            String cc = callingConvention != null ? callingConvention : "";
            boolean protoHasThiscall = prototype != null && (prototype.contains("__thiscall") || cc.contains("__thiscall"));
            if (protoHasThiscall && prototype != null && !prototype.contains("void *this") && !prototype.contains("void * this")) {
                warnings.add("For __thiscall/__fastcall member functions, also call set_function_this_type "
                     + "with the concrete struct/class pointer (e.g. MyWidget *) so the decompiler "
                     + "uses typed 'this' field access instead of void*.");
            }
            if (!result.getErrorMessage().isEmpty()) {
                for (String line : result.getErrorMessage().split("\n")) {
                    if (!line.isBlank()) warnings.add(line.trim());
                }
            }

            Map<String, Object> extras = new LinkedHashMap<>();
            extras.put("address", func.getEntryPoint().toString(false));
            extras.put("prototype", prototype);
            if (callingConvention != null && !callingConvention.isEmpty()) {
                extras.put("calling_convention", callingConvention);
            }
            if (!warnings.isEmpty()) extras.put("warnings", warnings);
            return Response.success(
                    "Successfully set prototype for function at "
                            + func.getEntryPoint().toString(false),
                    extras);
        } else {
            return Response.err("Failed to set function prototype: " + result.getErrorMessage());
        }
    }

    /**
     * Helper method that applies the function prototype within a transaction.
     * v3.0.1: Preserves existing plate comment across prototype changes.
     * @return true when the signature (and optional convention) applied
     */
    boolean applyFunctionPrototype(Program program, Function func, String prototype,
                                      String callingConvention, StringBuilder errorMessage) {
        try {
            Address addr = func.getEntryPoint();
            Msg.info(this, "Setting prototype for function " + func.getName() + ": " + prototype);

            // v3.0.1: Save existing plate comment before prototype change (which may wipe it)
            String savedPlateComment = func.getComment();

            // Use ApplyFunctionSignatureCmd to parse and apply the signature
            boolean applied = parseFunctionSignatureAndApply(program, addr, prototype, callingConvention, errorMessage);

            // v3.0.1: Restore plate comment if it was wiped by prototype change
            if (savedPlateComment != null && !savedPlateComment.isEmpty()) {
                String currentComment = func.getComment();
                if (currentComment == null || currentComment.isEmpty() ||
                    currentComment.startsWith("Setting prototype:")) {
                    WriteTx txRestore = WriteTx.begin(program, "Restore plate comment after prototype");
                    try {
                        func.setComment(savedPlateComment);
                        Msg.info(this, "Restored plate comment after prototype change for " + func.getName());
                    } finally {
                        txRestore.end(true);
                    }
                }
            }
            return applied;

        } catch (Exception e) {
            String msg = "Error setting function prototype: " + ServiceUtils.failureMessage(e);
            errorMessage.append(msg);
            Msg.error(this, msg, e);
            return false;
        }
    }

    /**
     * Parse and apply the function signature with error handling.
     * @return true when the signature (and optional convention) applied
     */
    boolean parseFunctionSignatureAndApply(Program program, Address addr, String prototype,
                                              String callingConvention, StringBuilder errorMessage) {
        // Use ApplyFunctionSignatureCmd to parse and apply the signature
        WriteTx txProto = WriteTx.begin(program, "Set function prototype");
        boolean signatureApplied = false;
        try {
            // Get data type manager
            DataTypeManager dtm = program.getDataTypeManager();

            // Create function signature parser without DataTypeManagerService
            // to prevent UI dialogs from popping up (pass null instead of dtms)
            ghidra.app.util.parser.FunctionSignatureParser parser =
                new ghidra.app.util.parser.FunctionSignatureParser(dtm, null);

            // Parse the prototype into a function signature
            ghidra.app.util.parser.FunctionSignatureParser.FsParseResult parsed =
                parser.parseWithNamespace(null, prototype);
            ghidra.program.model.data.FunctionDefinitionDataType sig = parsed.functionDefinition();

            // The command gives an unnamed function the prototype's name, without its namespace.
            Function func = program.getFunctionManager().getFunctionAt(addr);
            boolean takesName = func != null && func.getSymbol().getSource() == SourceType.DEFAULT;

            // Create and apply the command
            ghidra.app.cmd.function.ApplyFunctionSignatureCmd cmd =
                new ghidra.app.cmd.function.ApplyFunctionSignatureCmd(
                    addr, sig, SourceType.USER_DEFINED);

            // Apply the command to the program
            boolean cmdResult = cmd.applyTo(program, new ConsoleTaskMonitor());

            if (cmdResult) {
                if (takesName && parsed.namespace() != null) {
                    FunctionName.parse(program, parsed.namespace().getPath() + Namespace.DELIMITER + sig.getName())
                        .applyTo(func);
                }
                signatureApplied = true;
                Msg.info(this, "Successfully applied function signature");
            } else {
                String msg = "Command failed: " + cmd.getStatusMsg();
                errorMessage.append(msg);
                Msg.error(this, msg);
            }
        } catch (Exception e) {
            String msg = "Error applying function signature: " + ServiceUtils.failureMessage(e);
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        } finally {
            txProto.end(signatureApplied);
        }

        // Apply calling convention after the signature, in the same executeWrite unit,
        // so ApplyFunctionSignatureCmd does not override it.
        if (signatureApplied && callingConvention != null && !callingConvention.isEmpty()) {
            WriteTx txConv = WriteTx.begin(program, "Set calling convention");
            boolean conventionApplied = false;
            try {
                conventionApplied = applyCallingConvention(program, addr, callingConvention, errorMessage);
                return conventionApplied;
            } catch (Exception e) {
                String msg = "Error in calling convention transaction: " + ServiceUtils.failureMessage(e);
                errorMessage.append(msg);
                Msg.error(this, msg, e);
                return false;
            } finally {
                txConv.end(conventionApplied);
            }
        }
        return signatureApplied;
    }

    /**
     * Apply a calling convention to a function at the given address.
     */
    public boolean applyCallingConvention(Program program, Address addr, String callingConvention, StringBuilder errorMessage) {
        try {
            Function func = ServiceUtils.getFunctionForAddress(program, addr);
            if (func == null) {
                errorMessage.append("Could not find function to set calling convention");
                return false;
            }

            // Get the program's calling convention manager
            ghidra.program.model.lang.CompilerSpec compilerSpec = program.getCompilerSpec();
            ghidra.program.model.lang.PrototypeModel callingConv = null;

            // Get all available calling conventions
            ghidra.program.model.lang.PrototypeModel[] available = compilerSpec.getCallingConventions();

            // Try to find matching calling convention by name
            String targetName = callingConvention.toLowerCase();
            for (ghidra.program.model.lang.PrototypeModel model : available) {
                String modelName = model.getName().toLowerCase();
                if (modelName.equals(targetName) ||
                    modelName.equals("__" + targetName) ||
                    modelName.replace("__", "").equals(targetName.replace("__", ""))) {
                    callingConv = model;
                    break;
                }
            }

            if (callingConv != null) {
                func.setCallingConvention(callingConv.getName());
                Msg.info(this, "Set calling convention to: " + callingConv.getName());
                return true;  // Successfully applied
            } else {
                String msg = "Unknown calling convention: " + callingConvention + ". ";
                // List available calling conventions for debugging
                StringBuilder availList = new StringBuilder("Available calling conventions: ");
                for (ghidra.program.model.lang.PrototypeModel model : available) {
                    availList.append(model.getName()).append(", ");
                }
                String availMsg = availList.toString();
                msg += availMsg;

                errorMessage.append(msg);
                Msg.warn(this, msg);
                Msg.info(this, availMsg);

                return false;  // Convention not found
            }

        } catch (Exception e) {
            String msg = "Error setting calling convention: " + ServiceUtils.failureMessage(e);
            errorMessage.append(msg);
            Msg.error(this, msg, e);
            return false;
        }
    }

    // ========================================================================
    // Variable type methods
    // ========================================================================

    /**
     * Parse "-0x88", "-136" or "Stack[-0x88]" (optionally ":size") into a frame offset.
     */
    private static Integer parseStackOffset(String text) {
        if (text == null) return null;
        String trimmed = text.strip().replace("Stack[", "").replace("]", "");
        int colon = trimmed.indexOf(':');
        if (colon > 0) trimmed = trimmed.substring(0, colon);
        if (trimmed.isEmpty()) return null;
        try {
            if (trimmed.startsWith("-0x") || trimmed.startsWith("-0X")) {
                return -Integer.parseInt(trimmed.substring(3), 16);
            }
            if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
                return Integer.parseInt(trimmed.substring(2), 16);
            }
            return Integer.parseInt(trimmed);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Build the decompiler-default-name guidance appended to a "variable not found"
     * error from set_variable_type. Pure function of the requested name and the
     * current high-symbol names, so it is unit-testable without a live decompile.
     *
     * <p>Ghidra default names follow {@code <prefix>Var<digits>} (uVar1, puVar3, iVar5,
     * psVar7, ...). When such a name misses, there are two recoverable causes:
     * <ul>
     *   <li><b>SSA-renumber drift</b> — same-prefix default names still exist but with
     *       different digits, because a previous set_variable_type call re-decompiled
     *       and renumbered the temporaries. Fix: batch with set_variables.</li>
     *   <li><b>Renamed-away / register-resident</b> — no default-named variables remain at
     *       all (they were renamed, or the function is register/SIMD-heavy so Ghidra names
     *       them local_&lt;REG&gt;_*). The caller is working from a stale decompilation. Fix:
     *       re-decompile for current names, or batch with set_variables.</li>
     * </ul>
     *
     * @return the hint sentence (with trailing space), or "" when no hint applies.
     */
    public static String buildVariableNameHint(String variableName, List<String> availableNames) {
        if (variableName == null || !variableName.matches("^[a-z]+Var\\d+$")) {
            return "";
        }
        if (availableNames == null) {
            availableNames = java.util.Collections.emptyList();
        }
        String prefix = variableName.replaceAll("\\d+$", "");
        boolean hasSamePrefix = availableNames.stream()
                .anyMatch(n -> n != null && n.startsWith(prefix) && n.matches("^[a-z]+Var\\d+$"));
        if (hasSamePrefix) {
            return "Hint: this looks like SSA-renumber drift from a previous "
                    + "set_variable_type call in the same function. "
                    + "Use set_variables for ALL variable type+rename changes in one "
                    + "atomic call to avoid this — individual set_variable_type "
                    + "calls trigger re-decompilation that renumbers SSA temporaries. ";
        }
        boolean hasAnyDefaultName = availableNames.stream()
                .anyMatch(n -> n != null && n.matches("^[a-z]+Var\\d+$"));
        if (!hasAnyDefaultName) {
            return "Hint: '" + variableName + "' is a Ghidra decompiler default name, but no "
                    + "default-named (uVarN/iVarN/puVarN) variables remain in this function — "
                    + "they have been renamed already, or the variables are register-resident "
                    + "(e.g. local_ESI_*, local_MM*) in a register/SIMD-heavy function. You are "
                    + "likely working from a stale decompilation: re-decompile to read the current "
                    + "names from the Available list above, then retype — or use set_variables to "
                    + "rename+retype in one atomic call. ";
        }
        return "";
    }

    /**
     * Set a local variable's type using HighFunctionDBUtil.updateDBVariable.
     */
    // set_local_variable_type merged into set_variable_type in 7.0.0; kept as the shared impl
    // that set_variable_type (and set_variable_type) delegate to.
    public Response setLocalVariableType(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "variable_name", source = ParamSource.BODY, aliases = {"variableName"}) String variableName,
            @Param(value = "new_type", source = ParamSource.BODY, aliases = {"newType"}) String newType,
            @Param(value = "program", defaultValue = "") Program program) {
        // Input validation
        

        if (variableName == null || variableName.isEmpty()) {
            return Response.err("Variable name is required");
        }

        if (newType == null || newType.isEmpty()) {
            return Response.err("New type is required");
        }

        // Reject undefined -> undefined (no improvement)
        if (newType.startsWith("undefined")) {
            return Response.err("Rejected: new type '" + newType + "' is still undefined. "
                    + "Resolve to a concrete type: byte, ushort, int, uint, void *, etc.");
        }

        boolean ambient = program != null && program.getCurrentTransactionInfo() != null;
        try {
            String text = threadingStrategy.executeWrite(program, "Set variable type", () -> {
                    DecompileResults results = decompileFunction(func, program);
                if (results == null || !results.decompileCompleted()) {
                    throw new Refusal("Decompilation failed for function at " + func.getName());
                }

                ghidra.program.model.pcode.HighFunction highFunction = results.getHighFunction();
                if (highFunction == null) {
                    throw new Refusal("No high function available");
                }

                // Find the symbol by name
                HighSymbol symbol = findSymbolByName(highFunction, variableName);
                if (symbol == null) {
                    // PRIORITY 2 FIX: Provide helpful diagnostic information
                    StringBuilder notFound = new StringBuilder();
                    notFound.append("Variable '").append(variableName)
                            .append("' not found in decompiled function. ");

                    // List available variables for user guidance
                    List<String> availableNames = new ArrayList<>();
                    Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
                    while (symbols.hasNext()) {
                        availableNames.add(symbols.next().getName());
                    }

                    if (!availableNames.isEmpty()) {
                        notFound.append("Available variables: ")
                                .append(String.join(", ", availableNames))
                                .append(". ");
                    }

                    // Decompiler-default-name guidance (SSA churn / renamed-away /
                    // register-resident). Pure function of the requested name + the
                    // available high-symbol names — see buildVariableNameHint.
                    notFound.append(buildVariableNameHint(variableName, availableNames));

                    // Check if variable exists in low-level API but not high-level (phantom variable)
                    Variable[] lowLevelVars = func.getLocalVariables();
                    boolean isPhantomVariable = false;
                    for (Variable v : lowLevelVars) {
                        if (v.getName().equals(variableName)) {
                            isPhantomVariable = true;
                            break;
                        }
                    }

                    if (isPhantomVariable) {
                        notFound.append("NOTE: Variable '").append(variableName)
                                .append("' exists in stack frame but not in decompiled code. ")
                                .append("This is a phantom variable created by Ghidra's stack analysis ")
                                .append("that was optimized away during decompilation. ")
                                .append("You cannot set the type of phantom variables. ")
                                .append("Only variables visible in the decompiled code can be typed.");
                    }

                    throw new Refusal(notFound.toString());
                }

                // Get high variable -- may be null for EBP-pinned / SSA-only symbols.
                // updateDBVariable works without a HighVariable (rename path proves this),
                // so we skip the null guard and fall through to updateVariableType directly.
                HighVariable highVar = symbol.getHighVariable();
                String oldType = highVar != null
                    ? highVar.getDataType().getName()
                    : symbol.getDataType().getName();

                // Find the data type
                DataTypeManager dtm = program.getDataTypeManager();
                DataType dataType = ServiceUtils.resolveDataType(dtm, newType);

                if (dataType == null) {
                    StringBuilder unresolved = new StringBuilder("Could not resolve data type: ").append(newType);
                    // Provide actionable hint for pointer types
                    if (newType.endsWith("*")) {
                        String baseTypeName = newType.substring(0, newType.length() - 1).trim();
                        if (!baseTypeName.isEmpty() && !baseTypeName.equals("void")) {
                            unresolved.append(". Hint: struct '").append(baseTypeName)
                                .append("' does not exist. Create it first with create_struct(name=\"")
                                .append(baseTypeName).append("\", fields=[...]), then retry set_variable_type.");
                        }
                    }
                    throw new Refusal(unresolved.toString());
                }

                dataType = dataType.clone(dtm);
                String requestError = validateVariableTypeRequest(newType, dataType);
                if (requestError != null) throw new Refusal(requestError);

                // Apply the type change in a transaction
                StringBuilder errorDetails = new StringBuilder();
                if (updateVariableType(program, symbol, dataType, errorDetails)) {
                    return "Success: Changed type of variable '" + variableName
                            + "' from '" + oldType + "' to '"
                            + dataType.getName() + "'"
                            + ". WARNING: Type changes trigger re-decompilation which may create new SSA variables. "
                            + "Call get_functions(fields=parameters,locals) after all type changes to discover any new variables.";
                }

                // Provide detailed error message including storage location
                String storageInfo = "unknown";
                try {
                    storageInfo = symbol.getStorage().toString();
                } catch (Exception e) {
                    // If we can't get storage, continue without it
                }

                StringBuilder failMsg = new StringBuilder();
                failMsg.append("Failed to update variable type for '").append(variableName).append("'");
                failMsg.append(" (Storage: ").append(storageInfo).append(")");

                if (errorDetails.length() > 0) {
                    failMsg.append(". Details: ").append(errorDetails.toString());
                }

                // Add helpful guidance for known limitations
                if (storageInfo.startsWith("Stack[-") && storageInfo.contains(":4")) {
                    failMsg.append(". Note: Stack-based local variables with 4-byte size may have type-setting limitations in Ghidra's API");
                }
                throw new Refusal(failMsg.toString());
            });
            return Response.success(text);
        } catch (Refusal r) {
            return Response.err(r.getMessage() + (ambient
                ? " The surrounding transaction owns any partial changes; they were not rolled back here."
                : ""));
        } catch (Exception e) {
            Msg.error(this, "Set variable type failed", e);
            return ServiceUtils.fail("Write", e);
        }
    }

    /**
     * Parameter-typing entry point (delegates to setLocalVariableType).
     */
    // set_parameter_type merged into set_variable_type in 7.0.0; kept as an internal helper.
    public Response setParameterTypeEndpoint(
            @Param(value = "function_address", paramType = "address", source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "parameter_name", source = ParamSource.BODY, aliases = {"parameterName"}) String parameterName,
            @Param(value = "new_type", source = ParamSource.BODY, aliases = {"newType"}) String newType,
            @Param(value = "program", defaultValue = "") Program program) {
        if ("this".equals(parameterName)) {
            return setFunctionThisType(func, newType, program);
        }
        return setLocalVariableType(func, parameterName, newType, program);
    }

    /**
     * Retype the implicit {@code this} pointer for {@code __thiscall} / {@code __fastcall} member
     * functions so decompilation shows {@code this->field} with the correct struct/class type.
     */
    @McpTool(path = "/set_function_this_type", method = "POST",
            description = "Type the implicit 'this' of a __thiscall/__fastcall member function by associating the function with its class. Ghidra's auto-'this' (ECX on x86) is an immutable auto-parameter; with auto-storage it derives its type from the function's parent Class namespace, matched by name to a same-named structure. This tool finds/creates a class namespace for the struct and moves the function into it (no custom storage). Pass 'MyClass *' or 'MyClass'; the structure MyClass must already exist (create_struct). On programs with multiple address spaces, prefix function_address with the space name (mem:1000).",
            category = "function", access = ToolAccess.WRITE)
    public Response setFunctionThisType(
            @Param(value = "function_address", aliases = {"address", "name", "function_name", "function"},
                   paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function (0x<hex> or <space>:<hex>).") Function func,
            @Param(value = "this_type", source = ParamSource.BODY, aliases = {"thisType"},
                   description = "Class type for this, e.g. 'MyWidget *' or 'MyWidget'. The base struct name becomes the function's class.") String thisType,
            @Param(value = "program", defaultValue = "") Program program) {

        if (func == null) {
            return Response.err("Function address is required");
        }
        if (thisType == null || thisType.isEmpty()) {
            return Response.err("this_type is required");
        }
        if (thisType.startsWith("undefined")) {
            return Response.err("Rejected: this_type must be a concrete struct/class pointer, not " + thisType);
        }
        try {
            String text = threadingStrategy.executeWrite(program, "Associate function with class for 'this'", () -> {
                    // The this_type names the owning class. Its base must be an existing structure,
                // because Ghidra derives the auto-'this' type from a class namespace that is
                // associated by name with a same-named struct.
                DataTypeManager dtm = program.getDataTypeManager();
                DataType pointerType = resolveThisPointerType(dtm, thisType);
                if (!(pointerType instanceof Pointer)) {
                    throw new Refusal("Could not resolve this_type '" + thisType
                            + "' to a pointer. Create the structure first with create_struct, then retry.");
                }
                DataType base = ((Pointer) pointerType).getDataType();
                if (!(base instanceof Structure)) {
                    throw new Refusal("'this' must point to a structure/class type; '"
                            + (base != null ? base.getName() : "void")
                            + "' is not a structure. Ghidra derives the 'this' type from a same-named struct.");
                }
                String className = base.getName();

                // The member function must already have an implicit 'this'; that only exists for a
                // hasThis convention (__thiscall/__fastcall). Bail out before mutating anything so
                // non-member functions are not silently re-parented into a class.
                Parameter thisParam = findAutoThisParameter(func);
                if (thisParam == null) {
                    String cc;
                    try {
                        cc = func.getCallingConventionName();
                    } catch (Exception ignored) {
                        cc = "";
                    }
                    throw new Refusal(func.getName()
                            + " has no implicit 'this' parameter (calling convention '"
                            + (cc == null || cc.isEmpty() ? "(default)" : cc)
                            + "'). Set it to __thiscall with set_function_prototype, then retry.");
                }

                // Auto-parameters are immutable via the API; the 'this' auto-parameter instead
                // obtains its type from the function's parent Class namespace (auto-storage). So we
                // place the function in a GhidraClass named after the struct rather than retyping
                // 'this' directly. This is the same model as the decompiler's "Auto Fill in Class
                // Structure" / re-parenting via the Symbol Tree — no custom storage required.
                SymbolTable st = program.getSymbolTable();
                Namespace global = program.getGlobalNamespace();
                GhidraClass classNs;
                Namespace existing = st.getNamespace(className, global);
                if (existing == null) {
                    classNs = st.createClass(global, className, SourceType.USER_DEFINED);
                } else if (existing instanceof GhidraClass) {
                    classNs = (GhidraClass) existing;
                } else {
                    classNs = st.convertNamespaceToClass(existing);
                }

                Namespace currentNs = func.getParentNamespace();
                boolean alreadyInClass = currentNs instanceof GhidraClass
                        && className.equals(currentNs.getName());
                if (!alreadyInClass) {
                    func.getSymbol().setNamespace(classNs);
                }

                // Re-read the auto-'this' so we report the type Ghidra now derives from the class.
                thisParam = findAutoThisParameter(func);
                DataType resolvedThis = thisParam != null ? thisParam.getDataType() : pointerType;
                String resolvedName = resolvedThis != null ? resolvedThis.getDisplayName() : (className + " *");
                return (alreadyInClass ? "Confirmed " : "Moved ") + func.getName()
                        + (alreadyInClass ? " in class " : " into class ") + className
                        + "; 'this' types as " + resolvedName
                        + " (auto-storage). Call force_decompile, or get_functions with fields=decompiled_code, to refresh output.";
            });
            return Response.success(text);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            return ServiceUtils.fail("set_function_this_type", e);
        }
    }

    /** Locate the implicit {@code this} (auto-parameter or explicit) on a member function. */
    static Parameter findAutoThisParameter(Function func) {
        if (func == null) {
            return null;
        }
        for (Parameter param : func.getParameters()) {
            if (param.isAutoParameter() && param.getAutoParameterType() == AutoParameterType.THIS) {
                return param;
            }
            if ("this".equals(param.getName())) {
                return param;
            }
        }
        return null;
    }

    /**
     * Alias for {@link #setLocalVariableType} — name matches Ghidra UI "Retype Variable".
     */
    @McpTool(path = "/set_variable_type", method = "POST",
            description = "Set the data type of a function variable (local OR parameter) by name at the decompiler (high-level) layer. Pass variable_name='this' to type a __thiscall/__fastcall implicit this. Replaces set_local_variable_type / set_parameter_type / set_decompiler_variable_type.",
            category = "function", access = ToolAccess.WRITE)
    public Response setDecompilerVariableType(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function that owns the variable. Accepts 0x<hex> "
                               + "(default space) or <space>:<hex> (e.g., mem:1000, code:ff00); use "
                               + "get_address_spaces first on targets that are not "
                               + "address-space-agnostic.") Function func,
            @Param(value = "variable_name", source = ParamSource.BODY, aliases = {"parameter_name"},
                   description = "Local or parameter to retype, named exactly as the decompiler shows it "
                               + "(get_functions fields=parameters,locals lists them). The literal value 'this' is "
                               + "special-cased and routes to set_function_this_type.") String variableName,
            @Param(value = "new_type", source = ParamSource.BODY,
                   description = "New data type, resolved recursively (pointer chains, array syntax such "
                               + "as dword[8], existing struct/enum names). A type starting with `undefined` "
                               + "is REJECTED whatever the current type is — swapping one undefined width "
                               + "for another is a no-op, not documentation. For 'this', a bare struct name "
                               + "is auto-suffixed with ' *'.") String newType,
            @Param(value = "program", defaultValue = "") Program program) {
        if ("this".equals(variableName)) {
            return setFunctionThisType(func, newType, program);
        }
        return setLocalVariableType(func, variableName, newType, program);
    }

    @McpTool(path = "/adjust_pointer_offset", method = "POST",
            description = "Apply Ghidra's Adjust Pointer Offset to a pointer variable, including 'this'. Creates a pointer typedef with a component offset so decompilation can render ADJ(pointer). The offset is the pointer's signed byte displacement from the start of base_type, NOT the adjustment instruction's delta. Preserves pointer width and storage. An implicit auto-parameter requires custom storage; this function-wide change is reported. Existing typedefs with different settings are rejected, not overwritten.",
            category = "function", access = ToolAccess.WRITE)
    public Response adjustPointerOffset(
            @Param(value = "function_address", paramType = "address", source = ParamSource.BODY,
                    description = "Function entry address (0x<hex> or <space>:<hex>).") String functionAddress,
            @Param(value = "variable_name", source = ParamSource.BODY,
                    description = "Pointer local or parameter name exactly as shown by the decompiler, including 'this'.") String variableName,
            @Param(value = "base_type", source = ParamSource.BODY,
                    description = "Containing data type, not a pointer; use a full category path to disambiguate. For a secondary base at byte 36, use the complete object type.") String baseType,
            @Param(value = "component_offset", source = ParamSource.BODY,
                    description = "Signed byte displacement from the containing object start, decimal or hex (36 or 0x24). For this -= 36, pass positive 36. Zero creates an unshifted pointer typedef.") String offsetText,
            @Param(value = "name", source = ParamSource.BODY, defaultValue = "",
                    description = "Reusable pointer typedef name. Omit for a name derived from the containing type, offset and pointer width. Created in base_type's category.") String name,
            @Param(value = "program", defaultValue = "") Program program) {
        if (functionAddress == null || functionAddress.isBlank()) return Response.err("Function address is required");
        if (variableName == null || variableName.isBlank()) return Response.err("Variable name is required");
        if (baseType == null || baseType.isBlank()) return Response.err("Base type is required");
        final int offset;
        try {
            offset = Math.toIntExact(Long.decode(offsetText == null ? "" : offsetText.trim()));
        } catch (Exception e) {
            return Response.err("Invalid pointer offset: " + offsetText);
        }
        Address address = ServiceUtils.parseAddress(program, functionAddress);
        if (address == null) return Response.err(ServiceUtils.getLastParseError());
        try {
            return threadingStrategy.executeRead(() -> {
                Function function = ServiceUtils.getFunctionForAddress(program, address);
                if (function == null) return Response.err("No function at address: " + functionAddress);
                DecompileResults results = decompileFunction(function, program);
                if (results == null || !results.decompileCompleted() || results.getHighFunction() == null) {
                    return Response.err("Decompilation failed for function at " + functionAddress);
                }
                HighSymbol symbol = findSymbolByName(results.getHighFunction(), variableName);
                if (symbol == null || symbol.isGlobal()) return Response.err("Pointer variable not found: " + variableName);
                DataType current = symbol.getDataType();
                if (current instanceof TypeDef typedef) current = typedef.getBaseDataType();
                if (!(current instanceof Pointer)) return Response.err("Variable is not a pointer: " + variableName);
                final int pointerSize = current.getLength();
                return threadingStrategy.executeWrite(program, "Adjust pointer offset", () -> {
                    DataTypeManager dtm = program.getDataTypeManager();
                    DataType parent = baseType.startsWith("/") ? dtm.getDataType(baseType) : null;
                    if (parent == null) {
                        parent = ServiceUtils.resolveDataType(dtm, baseType);
                    }
                    if (parent == null) throw new IllegalArgumentException("Could not resolve base type: " + baseType);
                    DataType unwrapped = parent instanceof TypeDef typedef ? typedef.getBaseDataType() : parent;
                    if (unwrapped instanceof Pointer || parent.getLength() <= 0) {
                        throw new IllegalArgumentException("base_type must be a fixed-length containing type, not a pointer");
                    }
                    String typeName = name == null || name.isBlank()
                        ? parent.getName() + (offset < 0 ? "_ptrminus_" : "_ptr_")
                            + Math.abs((long) offset) + "_" + pointerSize : name;
                    DataType existing = dtm.getDataType(parent.getCategoryPath(), typeName);
                    TypeDef shifted;
                    if (existing != null) {
                        if (!(existing instanceof TypeDef typedef)
                                || !(typedef.getDataType() instanceof Pointer pointer)
                                || pointer.getLength() != pointerSize || pointer.getDataType() == null
                                || !pointer.getDataType().equals(parent)
                                || PointerTypedefInspector.hasPointerBitShift(typedef)
                                || PointerTypedefInspector.hasPointerBitMask(typedef)
                                || PointerTypedefInspector.getPointerType(typedef) != PointerType.DEFAULT
                                || PointerTypedefInspector.getPointerAddressSpace(typedef, program.getAddressFactory()) != null
                                || PointerTypedefInspector.getPointerComponentOffset(typedef) != offset) {
                            throw new IllegalArgumentException("Data type already exists with different pointer settings: " + existing.getPathName());
                        }
                        shifted = (TypeDef) existing;
                    } else {
                        shifted = (TypeDef) dtm.resolve(new TypedefDataType(parent.getCategoryPath(), typeName,
                            new PointerDataType(parent, pointerSize)), null);
                        ComponentOffsetSettingsDefinition.DEF.setValue(shifted.getDefaultSettings(), offset);
                    }
                    boolean customStorageEnabled = false;
                    boolean parameterUpdated = false;
                    if (symbol.isParameter()) {
                        Parameter parameter = function.getParameter(symbol.getCategoryIndex());
                        if (parameter != null && parameter.isAutoParameter()) {
                            // Auto-'this' derives its type from the class. Materialize it before
                            // retyping, otherwise Ghidra rejects or regenerates the shifted type.
                            function.setCustomVariableStorage(true);
                            customStorageEnabled = true;
                            parameter = function.getParameter(symbol.getCategoryIndex());
                        }
                        if (parameter != null && parameter.getVariableStorage().compareTo(symbol.getStorage()) == 0) {
                            parameter.setDataType(shifted, SourceType.USER_DEFINED);
                            parameterUpdated = true;
                        }
                    }
                    if (!parameterUpdated) {
                        HighFunctionDBUtil.updateDBVariable(symbol, null, shifted, SourceType.USER_DEFINED);
                    }
                    Variable persisted = HighFunctionDBUtil.getFunctionVariable(symbol);
                    if (persisted == null || !(persisted.getDataType() instanceof TypeDef actual)
                            || PointerTypedefInspector.getPointerComponentOffset(actual) != offset
                            || !actual.equals(shifted)) {
                        throw new IllegalStateException("Shifted pointer could not be read back after the write");
                    }
                    return Response.ok(JsonHelper.mapOf("status", "success", "variable_name", variableName,
                        "type_name", shifted.getName(), "type_path", shifted.getPathName(),
                        "base_type", parent.getPathName(), "offset",
                        PointerTypedefInspector.getPointerComponentOffset(actual),
                        "pointer_size", actual.getLength(), "custom_storage_enabled", customStorageEnabled,
                        "message", "Applied relative pointer type; re-decompile to see ADJ() where the containing object is accessed."));
                });
            });
        } catch (Exception e) {
            return Response.err("adjust_pointer_offset failed: " + e.getMessage());
        }
    }

    /**
     * The instances of a recovered variable grouped by the decompiler's merge group. A split can
     * only separate groups from each other, so a variable with one group has nothing to split.
     */
    static java.util.SortedMap<Short, List<Varnode>> instancesByMergeGroup(HighVariable high) {
        java.util.SortedMap<Short, List<Varnode>> groups = new TreeMap<>();
        Varnode[] instances = high.getInstances();
        if (instances != null) {
            for (Varnode vn : instances) {
                groups.computeIfAbsent(vn.getMergeGroup(), k -> new ArrayList<>()).add(vn);
            }
        }
        return groups;
    }

    /** Addresses of the instructions whose p-code writes {@code vn}. */
    private static Set<Address> definitionAddresses(Varnode vn) {
        Set<Address> out = new LinkedHashSet<>();
        ghidra.program.model.pcode.PcodeOp def = vn.getDef();
        if (def != null && def.getSeqnum() != null) out.add(def.getSeqnum().getTarget());
        return out;
    }

    /** Addresses of the instructions whose p-code reads {@code vn}. */
    private static Set<Address> useAddresses(Varnode vn) {
        Set<Address> out = new LinkedHashSet<>();
        Iterator<ghidra.program.model.pcode.PcodeOp> uses = vn.getDescendants();
        while (uses != null && uses.hasNext()) {
            ghidra.program.model.pcode.PcodeOp op = uses.next();
            if (op.getSeqnum() != null) out.add(op.getSeqnum().getTarget());
        }
        return out;
    }

    /** Where the given instances are written, else (for inputs) where they are read. */
    private static Set<Address> footprint(Collection<Varnode> instances) {
        Set<Address> defined = new TreeSet<>();
        Set<Address> used = new TreeSet<>();
        for (Varnode vn : instances) {
            defined.addAll(definitionAddresses(vn));
            used.addAll(useAddresses(vn));
        }
        return defined.isEmpty() ? used : defined;
    }

    private static boolean touches(Varnode vn, Address instruction) {
        return definitionAddresses(vn).contains(instruction) || useAddresses(vn).contains(instruction);
    }

    private static List<Map<String, Object>> describeMergeGroups(
            HighVariable high, java.util.SortedMap<Short, List<Varnode>> groups) {
        short primary = high.getRepresentative() != null ? high.getRepresentative().getMergeGroup() : 0;
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<Short, List<Varnode>> group : groups.entrySet()) {
            Set<Address> defined = new LinkedHashSet<>();
            Set<Address> used = new LinkedHashSet<>();
            boolean input = false;
            for (Varnode vn : group.getValue()) {
                defined.addAll(definitionAddresses(vn));
                used.addAll(useAddresses(vn));
                input |= vn.isInput();
            }
            List<String> definedText = new ArrayList<>();
            defined.forEach(a -> definedText.add(a.toString()));
            List<String> usedText = new ArrayList<>();
            used.forEach(a -> usedText.add(a.toString()));
            out.add(JsonHelper.mapOf("merge_group", (int) group.getKey(),
                "primary", group.getKey() == primary,
                "instance_count", group.getValue().size(),
                "is_input", input,
                "defined_at", definedText,
                "used_at", usedText));
        }
        return out;
    }

    @McpTool(path = "/get_variable_instances", method = "GET",
            description = "List the merge groups of a decompiled local variable: the separately-assignable parts the decompiler speculatively joined under one name, each with the instruction addresses that define and use it. Use it to decide whether a variable should be split and where, then pass a merge_group or one of its addresses to split_variable. A variable with a single merge group cannot be split. On programs with multiple address spaces, prefix addresses with the space name (mem:1000).",
            category = "function", access = ToolAccess.READ_ONLY)
    public Response getVariableInstances(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF,
                   description = "Function name or any address within the function that owns the variable.") Function func,
            @Param(value = "variable_name",
                   description = "Local variable named exactly as the decompiler shows it (get_functions fields=parameters,locals lists them).") String variableName,
            @Param(value = "program", defaultValue = "") Program program) {
        if (variableName == null || variableName.isBlank()) return Response.err("Variable name is required");
        try {
            return threadingStrategy.executeRead(() -> {
                DecompileResults results = decompileFunction(func, program);
                if (results == null || !results.decompileCompleted() || results.getHighFunction() == null) {
                    return Response.err("Decompilation failed for function at " + func.getName());
                }
                HighSymbol symbol = findSymbolByName(results.getHighFunction(), variableName);
                if (symbol == null) {
                    return Response.err(variableNotFoundMessage(results.getHighFunction(), variableName));
                }
                HighVariable high = symbol.getHighVariable();
                if (high == null) {
                    return Response.err("Variable '" + variableName + "' has no instances in the decompiled code "
                        + "(it exists only as a stored symbol), so there is nothing to list or split.");
                }
                java.util.SortedMap<Short, List<Varnode>> groups = instancesByMergeGroup(high);
                boolean isolated = symbol.isIsolated();
                boolean splittable = groups.size() > 1 && !isolated
                    && high instanceof ghidra.program.model.pcode.HighLocal;
                return Response.ok(JsonHelper.mapOf("status", "success",
                    "variable_name", variableName,
                    "type", high.getDataType().getName(),
                    "storage", symbol.getStorage().toString(),
                    "is_parameter", symbol.isParameter(),
                    "is_isolated", isolated,
                    "splittable", splittable,
                    "merge_groups", describeMergeGroups(high, groups)));
            });
        } catch (Exception e) {
            return ServiceUtils.fail("get_variable_instances", e);
        }
    }

    private static String variableNotFoundMessage(HighFunction highFunction, String variableName) {
        List<String> names = new ArrayList<>();
        Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) names.add(symbols.next().getName());
        return "Variable '" + variableName + "' not found in decompiled function. "
            + (names.isEmpty() ? "" : "Available variables: " + String.join(", ", names) + ". ")
            + buildVariableNameHint(variableName, names);
    }

    @McpTool(path = "/split_variable", method = "POST",
            description = "Split one instance of a decompiled local out into its own variable, the decompiler's 'Split Out As New Variable'. Use it when the decompiler reused one name for unrelated values that share a register or stack slot. Identify the part to split by an instruction address that defines or uses it (instruction_address) and/or a merge_group from get_variable_instances. The new variable gets new_name and a locked type (an undefined type becomes the unsigned integer of the same size). Only variables with more than one merge group can be split; re-decompile afterwards, since other default names may be renumbered. On programs with multiple address spaces, prefix addresses with the space name (mem:1000).",
            category = "function", access = ToolAccess.WRITE)
    public Response splitVariable(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function that owns the variable.") Function func,
            @Param(value = "variable_name", source = ParamSource.BODY,
                   description = "Local variable to split, named exactly as the decompiler shows it.") String variableName,
            @Param(value = "new_name", source = ParamSource.BODY,
                   description = "Name for the split-out variable. Must not already be used in the function.") String newName,
            @Param(value = "instruction_address", paramType = Param.ADDRESS, source = ParamSource.BODY, defaultValue = "",
                   description = "Address of an instruction that defines or uses the instance to split out. Required unless merge_group is given.") String addressText,
            @Param(value = "merge_group", source = ParamSource.BODY, defaultValue = "-1",
                   description = "Merge group from get_variable_instances. Required when instruction_address alone is ambiguous, otherwise optional.") int mergeGroup,
            @Param(value = "program", defaultValue = "") Program program) {
        if (variableName == null || variableName.isBlank()) return Response.err("Variable name is required");
        if (newName == null || newName.isBlank()) return Response.err("New name is required");
        final String requestedName = newName.strip();
        if (addressText == null || addressText.isBlank()) {
            if (mergeGroup < 0) return Response.err("Either instruction_address or merge_group is required; get_variable_instances lists both");
        }
        Address parsed = null;
        if (addressText != null && !addressText.isBlank()) {
            parsed = ServiceUtils.parseAddress(program, addressText);
            if (parsed == null) return Response.err(ServiceUtils.getLastParseError());
        }
        final Address at = parsed;
        try {
            String text = threadingStrategy.executeWrite(program, "Split variable", () -> {
                DecompileResults results = decompileFunction(func, program);
                if (results == null || !results.decompileCompleted()) {
                    throw new Refusal("Decompilation failed for function at " + func.getName());
                }
                HighFunction highFunction = results.getHighFunction();
                if (highFunction == null) throw new Refusal("No high function available");

                HighSymbol symbol = findSymbolByName(highFunction, variableName);
                if (symbol == null) throw new Refusal(variableNotFoundMessage(highFunction, variableName));
                HighVariable high = symbol.getHighVariable();
                if (high == null) {
                    throw new Refusal("Variable '" + variableName + "' has no instances in the decompiled code "
                        + "(it exists only as a stored symbol), so there is nothing to split");
                }
                if (!(high instanceof ghidra.program.model.pcode.HighLocal)) {
                    throw new Refusal("Variable '" + variableName + "' is not a local variable and cannot be split");
                }
                if (symbol.isIsolated()) {
                    throw new Refusal("Variable '" + variableName
                        + "' is already isolated (its type is locked), so the decompiler will not merge anything into it");
                }
                java.util.SortedMap<Short, List<Varnode>> groups = instancesByMergeGroup(high);
                if (groups.size() < 2) {
                    throw new Refusal("Variable '" + variableName + "' has a single merge group; there is nothing to split. "
                        + "Only variables the decompiler speculatively merged can be split.");
                }

                Address instruction = null;
                if (at != null) {
                    Instruction containing = program.getListing().getInstructionContaining(at);
                    instruction = containing != null ? containing.getAddress() : at;
                }
                Varnode chosen = null;
                Set<Short> candidates = new TreeSet<>();
                for (Map.Entry<Short, List<Varnode>> group : groups.entrySet()) {
                    if (mergeGroup >= 0 && group.getKey() != mergeGroup) continue;
                    for (Varnode vn : group.getValue()) {
                        if (instruction == null || touches(vn, instruction)) {
                            candidates.add(group.getKey());
                            if (chosen == null) chosen = vn;
                        }
                    }
                }
                String overview = " Merge groups: " + JsonHelper.toJson(describeMergeGroups(high, groups));
                if (candidates.isEmpty()) {
                    throw new Refusal(mergeGroup >= 0 && !groups.containsKey((short) mergeGroup)
                        ? "Variable '" + variableName + "' has no merge group " + mergeGroup + "." + overview
                        : "No instance of '" + variableName + "' is defined or used at " + addressText
                            + (mergeGroup >= 0 ? " in merge group " + mergeGroup : "") + "." + overview);
                }
                if (candidates.size() > 1) {
                    throw new Refusal("instruction_address " + addressText + " touches several merge groups " + candidates
                        + " of '" + variableName + "'; pass merge_group to choose one." + overview);
                }

                String originalName = symbol.getName();
                boolean nameLocked = symbol.isNameLocked();
                boolean instanceMapped = nameLocked
                    && chosen.getMergeGroup() == high.getRepresentative().getMergeGroup();
                if (requestedName.equals(originalName)) {
                    if (nameLocked && !instanceMapped) {
                        throw new Refusal("The name '" + originalName + "' is attached to another instance of the variable");
                    }
                } else if (!program.getSymbolTable().getSymbols(requestedName, func).isEmpty()) {
                    throw new Refusal("Duplicate name: '" + requestedName + "' is already used in " + func.getName());
                }

                // Captured from the unsplit graph: this is what the stored variable must reproduce.
                final Set<Address> expectedFootprint = footprint(groups.get(chosen.getMergeGroup()));

                HighVariable split;
                try {
                    split = highFunction.splitOutMergeGroup(high, chosen);
                } catch (ghidra.program.model.pcode.PcodeException e) {
                    throw new Refusal("Split failed: " + e.getMessage());
                }
                if (split == high && high instanceof ghidra.program.model.pcode.HighParam) {
                    throw new Refusal("The instance belongs to the parameter's own merge group; rename the parameter instead");
                }
                HighSymbol splitSymbol = split.getSymbol();
                if (splitSymbol == null) throw new Refusal("The decompiler produced no symbol for the split-out variable");

                DataType dataType = splitSymbol.getDataType();
                if (ghidra.program.model.data.Undefined.isUndefined(dataType)) {
                    dataType = ghidra.program.model.data.AbstractIntegerDataType.getUnsignedDataType(
                        dataType.getLength(), program.getDataTypeManager());
                }
                try {
                    HighFunctionDBUtil.updateDBVariable(splitSymbol, requestedName, dataType, SourceType.USER_DEFINED);
                } catch (ghidra.util.exception.DuplicateNameException | InvalidInputException e) {
                    throw new Refusal("Could not commit the split variable: " + e.getMessage());
                }
                String verification = verifyPersistedVariableUpdate(splitSymbol, requestedName, dataType);
                if (verification != null) throw new Refusal(verification);

                // The split lives only in this HighFunction until the stored variable binds to the
                // same values in a fresh decompile; a variable keyed by a hash of the split graph
                // can exist in the database and still never match again.
                DecompileResults fresh = decompileFunctionNoRetry(func, program);
                HighSymbol freshSymbol = fresh != null && fresh.decompileCompleted() && fresh.getHighFunction() != null
                    ? findSymbolByName(fresh.getHighFunction(), requestedName) : null;
                HighVariable freshHigh = freshSymbol != null ? freshSymbol.getHighVariable() : null;
                if (freshHigh == null) {
                    throw new Refusal("The split was written but '" + requestedName
                        + "' did not come back in a fresh decompile, so it would not persist");
                }
                Set<Address> actual = footprint(Arrays.asList(freshHigh.getInstances()));
                if (!actual.equals(expectedFootprint)) {
                    throw new Refusal("The split did not persist: after re-decompiling, '" + requestedName
                        + "' covers " + actual + " instead of " + expectedFootprint
                        + ". The stored variable could not be bound to the split values (storage "
                        + splitSymbol.getStorage() + ").");
                }

                return "Split '" + originalName + "' (merge group " + chosen.getMergeGroup() + ") out as '"
                    + requestedName + "' with type " + dataType.getName()
                    + ". Re-decompile (force_decompile or get_functions fields=decompiled_code) to see the result; "
                    + "other default-named variables may be renumbered.";
            });
            return Response.success(text);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Split variable failed", e);
            return ServiceUtils.fail("split_variable", e);
        }
    }

    static DataType resolveThisPointerType(DataTypeManager dtm, String thisType) {
        if (dtm == null) {
            return null;
        }
        String normalized = thisType.trim();
        if (normalized.isEmpty()) {
            return null;
        }
        if (!normalized.contains("*")) {
            normalized = normalized + " *";
        }
        return ServiceUtils.resolveDataType(dtm, normalized);
    }

    @McpTool(path = "/list_class_members", method = "GET",
            description = "List the member functions of a C++ class. A function counts as a member if it lives in the class's namespace (e.g. after set_function_this_type re-parents it) OR its implicit 'this' parameter types as '<class> *'. Each result reports how it matched (namespace / this_type / both). Replaces the manual 'search __thiscall functions then read each signature' workflow.",
            category = "function", access = ToolAccess.READ_ONLY)
    public Response listClassMembers(
            @Param(value = "class_name",
                   description = "Class / struct name, e.g. 'CWindow'.") String className,
            @Param(value = "offset", defaultValue = "0",
                   description = "Number of members to skip before this page starts; 0 begins at the "
                               + "first. Negative values are clamped to 0.") int offset,
            @Param(value = "limit", defaultValue = "200",
                   description = "Maximum members returned in this page (default 200). 0 or less: no limit.") int limit,
            @Param(value = "program", defaultValue = "") Program program) {
        if (className == null || className.trim().isEmpty()) {
            return Response.err("class_name is required");
        }
        final String cls = className.trim();
        try {
            return threadingStrategy.executeRead(() -> {
                SymbolTable st = program.getSymbolTable();
                Namespace global = program.getGlobalNamespace();
                Namespace classNs = st.getNamespace(cls, global);
                boolean isGhidraClass = classNs instanceof GhidraClass;

                List<Map<String, Object>> members = new ArrayList<>();
                for (Function func : program.getFunctionManager().getFunctions(true)) {
                    // (1) namespace membership: function lives under a non-global namespace
                    //     named after the class (GhidraClass or plain namespace).
                    Namespace parent = func.getParentNamespace();
                    boolean byNamespace = parent != null && !parent.isGlobal()
                            && cls.equals(parent.getName());

                    // (2) this-type membership: the implicit 'this' points at the class struct.
                    boolean byThis = false;
                    String thisTypeName = null;
                    Parameter thisParam = findAutoThisParameter(func);
                    if (thisParam != null) {
                        DataType dt = thisParam.getDataType();
                        if (dt instanceof Pointer) {
                            DataType base = ((Pointer) dt).getDataType();
                            if (base != null && cls.equals(base.getName())) {
                                byThis = true;
                                thisTypeName = dt.getDisplayName();
                            }
                        }
                    }

                    if (byNamespace || byThis) {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("address", func.getEntryPoint().toString(false));
                        m.put("name", func.getName(true));
                        m.put("matched_by", (byNamespace && byThis) ? "both"
                                : byNamespace ? "namespace" : "this_type");
                        if (thisTypeName != null) m.put("this_type", thisTypeName);
                        members.add(m);
                    }
                }

                Map<String, Object> extras = new LinkedHashMap<>();
                extras.put("class_name", cls);
                extras.put("class_namespace_exists", isGhidraClass);
                if (members.isEmpty()) {
                    extras.put("note", "No members found. A function matches if it is in the '" + cls
                            + "' namespace or its 'this' parameter types as '" + cls + " *'. Create the "
                            + "struct (create_struct) and associate functions with set_function_this_type.");
                }
                return ServiceUtils.paged("members", members, offset, limit, extras);
            });
        } catch (Exception e) {
            return ServiceUtils.fail("list_class_members", e);
        }
    }

    /**
     * Find a high symbol by name in the given high function.
     */
    HighSymbol findSymbolByName(ghidra.program.model.pcode.HighFunction highFunction, String variableName) {
        Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol s = symbols.next();
            if (s.getName().equals(variableName)) {
                return s;
            }
        }
        return null;
    }

    /** A decompiler's pseudo-type must not silently bind to an unrelated Code enum. */
    static String validateVariableTypeRequest(String requested, DataType resolved) {
        if (requested != null && requested.replaceAll("\\s+", "").equals("code*")) {
            DataType base = resolved instanceof Pointer p ? p.getDataType() : resolved;
            if (!(base instanceof ghidra.program.model.data.FunctionDefinition)) {
                return "The ambiguous type 'code *' resolved to " + resolved.getPathName()
                    + ", not a function pointer. Use an explicit function-definition type "
                    + "or void * for an opaque address.";
            }
        }
        return null;
    }

    /**
     * Verify the database annotation through the same recovered symbol used for
     * the write. A fresh SSA symbol can resolve to dynamic hash storage even
     * when the requested register or stack annotation is present, so looking
     * the variable up through that fresh symbol produces a false negative and
     * requires an otherwise unnecessary second decompilation.
     */
    String verifyPersistedVariableUpdate(HighSymbol symbol, String name, DataType expectedType) {
        return verifyPersistedVariableUpdate(symbol, name, expectedType,
            HighFunctionDBUtil::getFunctionVariable);
    }

    static String verifyPersistedVariableUpdate(HighSymbol symbol, String name,
            DataType expectedType, java.util.function.Function<HighSymbol, Variable> persistedVariable) {
        if (symbol == null) {
            return "Variable '" + name + "' was not present in the original recovered view";
        }
        Variable stored;
        try {
            stored = persistedVariable.apply(symbol);
        } catch (Exception e) {
            return "Could not verify persisted annotation for '" + name + "': " + e.getMessage();
        }
        if (stored == null) {
            return "No persisted DB variable is attached to original symbol '" + name
                + "' by storage and first-use PC";
        }
        if (!name.equals(stored.getName())) {
            return "Persisted DB name mismatch: requested '" + name + "', stored '"
                + stored.getName() + "'";
        }
        if (expectedType != null && !variableTypesMatch(expectedType, stored.getDataType())) {
            return "Persisted DB type mismatch for '" + name + "': requested "
                + expectedType.getPathName() + ", stored " + stored.getDataType().getPathName();
        }
        return null;
    }

    /** Ghidra represents an opaque void pointer as undefined*, never as a scalar undefined. */
    static boolean variableTypesMatch(DataType expected, DataType actual) {
        if (expected.isEquivalent(actual)) return true;
        if (expected instanceof Pointer requested && actual instanceof Pointer recovered
                && expected.getLength() == actual.getLength()) {
            DataType target = requested.getDataType();
            return (target == null || target instanceof ghidra.program.model.data.VoidDataType)
                && ghidra.program.model.data.Undefined.isUndefined(recovered.getDataType());
        }
        return false;
    }

    private HighFunction freshVariableView(Function function, Program program) {
        DecompileResults result = decompileFunctionNoRetry(function, program);
        return result != null && result.decompileCompleted() ? result.getHighFunction() : null;
    }

    /**
     * Apply the type update in a transaction.
     */
    boolean updateVariableType(Program program, HighSymbol symbol, DataType dataType,
                                       StringBuilder errorDetails) {
        WriteTx tx = WriteTx.begin(program, "Set variable type");
        boolean result = false;
        String storageInfo = "unknown";

        try {
            // Get storage information for detailed logging
            try {
                storageInfo = symbol.getStorage().toString();
            } catch (Exception e) {
                // If we can't get storage, continue without it
            }

            // Log variable storage information for debugging
            Msg.info(this, "Attempting to set type for variable: " + symbol.getName() +
                          ", storage: " + storageInfo + ", new type: " + dataType.getName());

            // Use HighFunctionDBUtil to update the variable with the new type
            HighFunctionDBUtil.updateDBVariable(
                symbol,                // The high symbol to modify
                symbol.getName(),      // Keep original name
                dataType,              // The new data type
                SourceType.USER_DEFINED // Mark as user-defined
            );

            String verification = verifyPersistedVariableUpdate(
                symbol, symbol.getName(), dataType);
            if (verification != null) {
                if (errorDetails != null) errorDetails.append(verification);
                return false;
            }

            result = true;
            Msg.info(this, "Successfully set variable type using HighFunctionDBUtil");

        } catch (ghidra.util.exception.DuplicateNameException e) {
            String msg = "Variable name conflict: " + e.getMessage();
            Msg.error(this, msg, e);
            if (errorDetails != null) {
                errorDetails.append(msg).append(" (Storage: ").append(storageInfo).append(")");
            }
        } catch (ghidra.util.exception.InvalidInputException e) {
            String msg;

            // FIX: Detect register-based storage and provide helpful error message
            if (storageInfo.contains("ESP:") || storageInfo.contains("EDI:") ||
                storageInfo.contains("EAX:") || storageInfo.contains("EBX:") ||
                storageInfo.contains("ECX:") || storageInfo.contains("EDX:") ||
                storageInfo.contains("ESI:") || storageInfo.contains("EBP:")) {

                msg = "Cannot set type for register-based variable '" + symbol.getName() +
                      "' at storage location: " + storageInfo + ". " +
                      "Register variables (ESP/EDI/EAX/etc) are decompiler temporaries and cannot have types set via API. " +
                      "Workaround: Manually retype this variable in Ghidra's decompiler UI (right-click -> Retype Variable). " +
                      "Ghidra limitation: " + e.getMessage();
            } else {
                msg = "Invalid input for variable type update: " + e.getMessage() +
                      " (Storage: " + storageInfo + ")";
            }

            Msg.error(this, msg, e);
            if (errorDetails != null) {
                errorDetails.append(msg);
            }
        } catch (IllegalArgumentException e) {
            String msg = "Illegal argument: " + e.getMessage();
            Msg.error(this, msg, e);
            if (errorDetails != null) {
                errorDetails.append(msg).append(" (Storage: ").append(storageInfo).append(")");
            }
        } catch (Exception e) {
            // Generic catch-all for unexpected exceptions
            String msg = "Unexpected error setting variable type: " + e.getClass().getName() + ": " + e.getMessage();
            Msg.error(this, msg, e);
            e.printStackTrace();  // Full stack trace for debugging
            if (errorDetails != null) {
                errorDetails.append(msg).append(" (Storage: ").append(storageInfo).append(")");
            }
        } finally {
            tx.end(result);
        }
        return result;
    }

    // ========================================================================
    // Function attribute methods
    // ========================================================================

    static NoReturnUpdateResult setNoReturnState(Function function, boolean noReturn) {
        List<Function> chain = new ArrayList<>();
        Function current = function;

        while (true) {
            chain.add(current);
            Function directTarget = current.getThunkedFunction(false);
            if (directTarget == null) {
                break;
            }

            if (current.hasNoReturn() != noReturn) {
                boolean detached = false;
                try {
                    current.setThunkedFunction(null);
                    detached = true;
                    current.setNoReturn(noReturn);
                } finally {
                    if (detached) {
                        current.setThunkedFunction(directTarget);
                    }
                }
            }

            current = directTarget;
        }

        Function terminal = current;
        terminal.setNoReturn(noReturn);

        for (Function candidate : chain) {
            boolean actual = candidate.hasNoReturn();
            if (actual != noReturn) {
                throw new IllegalStateException(
                    "No-return state did not persist for function " + candidate.getName()
                        + ": expected " + noReturn + ", actual " + actual);
            }
        }

        return new NoReturnUpdateResult(
            function.hasNoReturn(),
            terminal.hasNoReturn());
    }

    /**
     * Set a function's "No Return" attribute.
     *
     * This method controls whether Ghidra treats a function as non-returning (like exit(), abort(), etc.).
     * When a function is marked as non-returning:
     * - Call sites are treated as terminators (CALL_TERMINATOR)
     * - Decompiler doesn't show code execution continuing after the call
     * - Control flow analysis treats the call like a RET instruction
     *
     * @param functionAddrStr The function address in hex format (e.g., "0x401000")
     * @param noReturn true to mark as non-returning, false to mark as returning
     * @return Success or error message
     */
    @McpTool(path = "/set_function_no_return", method = "POST", description = "Mark function as no-return. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response setFunctionNoReturn(
            @Param(value = "function_address", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "no_return", source = ParamSource.BODY, aliases = {"noReturn"},
                   description = "True marks the function non-returning: its call sites become "
                               + "CALL_TERMINATOR, so control-flow analysis and the decompiler stop showing "
                               + "execution continuing past the call. False clears that back to an ordinary "
                               + "returning function. Required — there is no default.") boolean noReturn,
            @Param(value = "program", defaultValue = "") Program program) {
        if (func == null) {
            return Response.err("Function address is required");
        }

        record NoReturnOutcome(String message, NoReturnUpdateResult verified) {}

        try {
            NoReturnOutcome outcome = threadingStrategy.executeWrite(program, "Set function no return", () -> {

                    String oldState = func.hasNoReturn() ? "non-returning" : "returning";

                NoReturnUpdateResult verified = setNoReturnState(func, noReturn);
                String newState = verified.functionNoReturn() ? "non-returning" : "returning";

                String text = "Success: Set function '" + func.getName()
                        + "' at " + func.getEntryPoint().toString(false)
                        + " from " + oldState
                        + " to " + newState;

                Msg.info(this, "Set no-return=" + noReturn + " for function " + func.getName() + " at " + func.getEntryPoint().toString(false));
                return new NoReturnOutcome(text, verified);
            });
            return Response.success(outcome.message(), JsonHelper.mapOf(
                "function_no_return", outcome.verified().functionNoReturn(),
                "terminal_no_return", outcome.verified().terminalNoReturn()));
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Set no-return failed", e);
            return ServiceUtils.fail("Write", e);
        }
    }



    /**
     * Clear instruction-level flow override at a specific address.
     *
     * This method clears flow overrides that are set on individual instructions (like CALL_TERMINATOR).
     * Flow overrides can be set at:
     * 1. Function level (via setNoReturn) - affects all call sites globally
     * 2. Instruction level (per call site) - takes precedence over function-level settings
     *
     * Use this method to:
     * - Clear CALL_TERMINATOR overrides on specific CALL instructions
     * - Remove incorrect flow analysis overrides
     * - Allow execution to continue after a call that was marked as non-returning
     *
     * After clearing the override, Ghidra will re-analyze the instruction using default flow rules.
     *
     * @param instructionAddrStr The instruction address in hex format (e.g., "0x6fb5c8b9")
     * @return Success or error message
     */
    @McpTool(path = "/clear_instruction_flow_override", method = "POST", description = "Clear flow override at address. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.DESTRUCTIVE)
    public Response clearInstructionFlowOverride(
            @Param(value = "address", paramType = "address", source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Address addr,
            @Param(value = "program", defaultValue = "") Program program) {
        // Input validation
        if (addr == null) {
            return Response.err("Instruction address is required");
        }

        

        try {
            String text = threadingStrategy.executeWrite(program, "Clear instruction flow override", () -> {

                // Get the instruction at the address
                Listing listing = program.getListing();
                ghidra.program.model.listing.Instruction instruction = listing.getInstructionAt(addr);

                if (instruction == null) {
                    throw new Refusal("No instruction found at address " + addr.toString());
                }

                // Get the current flow override type (if any)
                ghidra.program.model.listing.FlowOverride oldOverride = instruction.getFlowOverride();

                // Clear the flow override by setting to NONE
                instruction.setFlowOverride(ghidra.program.model.listing.FlowOverride.NONE);

                String msg = "Success: Cleared flow override at " + addr.toString()
                        + " (was: " + oldOverride.toString() + ", now: NONE)";

                // Get the instruction's mnemonic for logging
                String mnemonic = instruction.getMnemonicString();
                Msg.info(this, "Cleared flow override for instruction '" + mnemonic + "' at " + addr.toString() +
                         " (previous override: " + oldOverride + ")");
                return msg;
            });
            return Response.success(text);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Clear flow override failed", e);
            return ServiceUtils.fail("Write", e);
        }
    }



    /**
     * Set custom storage for a local variable or parameter (v1.7.0).
     *
     * This overrides Ghidra's automatic variable storage detection, which is
     * the only way to express an argument layout no calling convention can
     * describe -- a prototype that assigns registers in a fixed ordered run,
     * say, so a function takes its arguments in R0+R2 or in a lone R28. Adding
     * a convention to the .cspec cannot express those; custom storage can.
     *
     * Until 2026-08-25 this method was a NO-OP: it read the current storage,
     * logged the request and returned HTTP 200. The stated reason (Ghidra's
     * storage API being "limited") was wrong -- Variable.setDataType(type,
     * storage, force, source) together with Function.setCustomVariableStorage
     * has been public API for many versions. Reporting success for a write
     * that never happened is worse than refusing it, because a caller cannot
     * tell the difference (#446).
     *
     * @param functionAddrStr Function address containing the variable
     * @param variableName Name of the variable to modify
     * @param storageSpec Storage specification: "EAX", "EAX:4", "R0:4,R2:4",
     *                    "Stack[-0x10]:4". Size defaults to the variable's
     *                    current data-type length when omitted.
     * @return The storage read back off the variable, or an error explaining
     *         why the requested location was refused
     */
    @McpTool(path = "/set_variable_storage", method = "POST", description = "Set a parameter's or local's storage location to a register, register pair, or stack slot. Accepts 'EAX', 'EAX:4', 'R0:4,R2:4' or 'Stack[-0x10]:4'; size defaults to the variable's data-type length. Use this when the argument layout cannot be expressed by any calling convention. Setting a PARAMETER's storage switches the whole function to custom variable storage (reported as custom_storage_enabled). The storage is read back after the write and returned in 'storage'. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response setVariableStorage(
            @Param(value = "function", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "variable_name", source = ParamSource.BODY,
                   description = "Local or parameter to address, matched by exact name against the "
                               + "function's variables.") String variableName,
            @Param(value = "storage", source = ParamSource.BODY,
                   description = "Storage specification: a location followed by a size in bytes, e.g. "
                               + "Stack[-0x10]:4, EBP:4, EAX:4. The response echoes it as "
                               + "requested_storage next to the variable's current_storage.") String storageSpec,
            @Param(value = "program", defaultValue = "") Program program) {
        
        if (variableName == null || variableName.isEmpty()) {
            return Response.err("Variable name is required");
        }
        if (storageSpec == null || storageSpec.isEmpty()) {
            return Response.err("Storage specification is required");
        }

        record StorageOutcome(String functionName, String variableKind, String previousStorage,
                              String storage, boolean enabledCustom) {}
        try {
            StorageOutcome outcome = threadingStrategy.executeWrite(program, "Set variable storage", () -> {

                    if (func == null) {
                    throw new Refusal("No function at address");
                }
                String functionName = func.getName();

                Variable targetVar = null;
                for (Variable var : func.getAllVariables()) {
                    if (var.getName().equals(variableName)) {
                        targetVar = var;
                        break;
                    }
                }
                if (targetVar == null) {
                    throw new Refusal("Variable '" + variableName + "' not found in function " + func.getName());
                }
                String previousStorage = targetVar.getVariableStorage().toString();
                boolean isParam = targetVar instanceof Parameter;
                String variableKind = isParam ? "parameter" : "local";
                boolean enabledCustom = false;

                // PARSE BEFORE TOUCHING THE FUNCTION'S STORAGE MODE. Enabling
                // custom storage is a FUNCTION-WIDE change -- it pins every
                // other parameter at its current location too -- so it must
                // never survive behind an error response. Parsing after
                // enabling it meant the most ordinary mistake there is, a
                // mistyped register name, answered "Unknown register 'R99'"
                // having already detached the whole parameter list from the
                // calling convention, with nothing in the response to say so.
                DataType currentType = targetVar.getDataType();
                int defaultSize = currentType != null ? currentType.getLength() : targetVar.getLength();
                VariableStorage newStorage;
                try {
                    newStorage = parseStorageSpec(program, storageSpec, defaultSize);
                } catch (InvalidInputException e) {
                    throw new Refusal(e.getMessage());
                }

                // A parameter's storage is owned by the calling convention until
                // custom storage is switched on; without this the assignment
                // below is silently re-derived from the .cspec and the caller
                // sees the convention's answer, not theirs. Enabling it REBUILDS
                // the parameter objects, so the old handle is stale and the
                // variable must be looked up again afterwards.
                if (isParam && !func.hasCustomVariableStorage()) {
                    func.setCustomVariableStorage(true);
                    enabledCustom = true;
                    targetVar = null;
                    for (Variable var : func.getAllVariables()) {
                        if (var.getName().equals(variableName)) {
                            targetVar = var;
                            break;
                        }
                    }
                    if (targetVar == null) {
                        revertCustomStorage(func, enabledCustom);
                        throw new Refusal("Variable '" + variableName + "' disappeared when custom storage was "
                                + "enabled on " + func.getName() + "; storage was not changed.");
                    }
                    currentType = targetVar.getDataType();
                }

                try {
                    // force=true so a size difference retypes rather than
                    // refusing; an invalid request still throws and is reported.
                    targetVar.setDataType(currentType, newStorage, true, SourceType.USER_DEFINED);
                } catch (InvalidInputException e) {
                    // VariableSizeException extends InvalidInputException, so
                    // this one catch covers both.
                    revertCustomStorage(func, enabledCustom);
                    throw new Refusal("Ghidra rejected storage '" + storageSpec + "' for '" + variableName
                            + "': " + e.getMessage());
                }

                // Read the storage back off the variable rather than echoing the
                // request. Ghidra normalises (and can coalesce) what it stores,
                // so the request is not evidence that the write took -- which is
                // exactly the failure this endpoint used to ship.
                Variable readBack = null;
                for (Variable var : func.getAllVariables()) {
                    if (var.getName().equals(variableName)) {
                        readBack = var;
                        break;
                    }
                }
                if (readBack == null) {
                    revertCustomStorage(func, enabledCustom);
                    throw new Refusal("Variable '" + variableName + "' could not be read back after the write");
                }
                VariableStorage actual = readBack.getVariableStorage();
                if (actual.compareTo(newStorage) != 0) {
                    revertCustomStorage(func, enabledCustom);
                    throw new Refusal("Storage did not take: requested " + newStorage
                            + " but the variable now reads " + actual
                            + ". This usually means the location overlaps another variable's storage.");
                }

                Msg.info(this, "Set variable storage for " + variableName + " in " + func.getName()
                        + ": " + previousStorage + " -> " + actual);
                return new StorageOutcome(functionName, variableKind, previousStorage, actual.toString(), enabledCustom);
            });
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "success");
            out.put("variable", variableName);
            out.put("variable_kind", outcome.variableKind());
            out.put("function", outcome.functionName());
            out.put("address", func.getEntryPoint().toString());
            out.put("previous_storage", outcome.previousStorage());
            out.put("storage", outcome.storage());
            out.put("requested_storage", storageSpec);
            if (outcome.enabledCustom()) {
                // Say it: this is a function-wide mode change, not a per-variable
                // one. Every other parameter is now pinned at whatever the calling
                // convention had assigned it, and will no longer track a later
                // change of convention.
                out.put("custom_storage_enabled", true);
                out.put("note", "Custom variable storage was switched on for " + outcome.functionName()
                        + " so this parameter's storage could be set. All of the function's parameters are "
                        + "now held at their current locations instead of being derived from its calling "
                        + "convention.");
            }
            return Response.ok(out);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Failed to execute set variable storage", e);
            return ServiceUtils.fail("set variable storage", e);
        }
    }


    // ========================================================================
    // Variable storage (#446)
    // ========================================================================

    /**
     * Undo a custom-variable-storage mode change THIS call made, so a refused
     * request never leaves the function's whole parameter list detached from its
     * calling convention. Only ever called when this call is the one that turned
     * it on -- a function that already had custom storage is left alone.
     *
     * This is load-bearing because the endpoint's error paths set a message and
     * return NORMALLY, so the surrounding transaction commits. Without it, a
     * request that was refused would still have permanently changed the
     * function, which is the mirror image of the bug #446 was filed for.
     */
    private static void revertCustomStorage(Function func, boolean enabledHere) {
        if (!enabledHere) {
            return;
        }
        try {
            func.setCustomVariableStorage(false);
        } catch (Exception e) {
            Msg.warn(FunctionService.class, "Could not restore convention-derived storage on "
                    + func.getName() + " after a refused set_variable_storage: " + e.getMessage());
        }
    }

    /**
     * Parse a signed integer that may be written in hex ("-0x10", "0x1c") or
     * decimal ("-16"). Long.decode handles the sign for both bases; parseInt
     * does not understand "0x" at all, which is the form Ghidra itself prints.
     */
    private static int parseSignedInt(String text) throws InvalidInputException {
        try {
            return Long.decode(text.trim()).intValue();
        } catch (NumberFormatException e) {
            throw new InvalidInputException("not an integer: '" + text + "'");
        }
    }

    /**
     * Turn a storage spec into a {@link VariableStorage}.
     *
     * Accepts the same shapes Ghidra prints in the Decompiler and that
     * get_function_variables already returns, so a caller can read storage from
     * one endpoint and hand it straight back to this one:
     *
     *   EAX                  register, sized from the variable's data type
     *   EAX:4                register, explicit size
     *   R0:4,R2:4            multi-piece (one value split across registers)
     *   Stack[-0x10]:4       stack slot at a signed offset
     *   Stack[-0x10]         stack slot, sized from the variable's data type
     *
     * defaultSize is the variable's current data-type length and is used for
     * any piece that does not carry an explicit ":size".
     */
    private static VariableStorage parseStorageSpec(Program program, String spec, int defaultSize)
            throws InvalidInputException {
        if (spec == null || spec.trim().isEmpty()) {
            throw new InvalidInputException("Storage specification is empty");
        }
        List<Varnode> varnodes = new ArrayList<>();
        for (String rawPiece : spec.split(",")) {
            String piece = rawPiece.trim();
            if (piece.isEmpty()) continue;

            // Split a trailing ":<size>". The size colon is always the LAST
            // colon and always after any ']', which keeps "Stack[-0x10]:4"
            // from being cut inside its brackets.
            int size = -1;
            String location = piece;
            int bracket = piece.lastIndexOf(']');
            int colon = piece.lastIndexOf(':');
            if (colon > bracket && colon > 0 && colon < piece.length() - 1) {
                String tail = piece.substring(colon + 1).trim();
                if (tail.matches("\\d+")) {
                    size = Integer.parseInt(tail);
                    location = piece.substring(0, colon).trim();
                }
            }
            if (size == 0) {
                throw new InvalidInputException("Storage size must be greater than zero: '" + piece + "'");
            }

            if (location.toLowerCase(Locale.ROOT).startsWith("stack[")) {
                int close = location.indexOf(']');
                if (close < 0) {
                    throw new InvalidInputException("Unterminated stack offset in '" + piece + "' (expected Stack[-0x10]:4)");
                }
                int stackOffset = parseSignedInt(location.substring("stack[".length(), close));
                int stackSize = size > 0 ? size : defaultSize;
                if (stackSize <= 0) {
                    throw new InvalidInputException(
                            "Cannot infer a size for '" + piece + "'; give one explicitly (e.g. Stack[-0x10]:4)");
                }
                Address stackAddr = program.getAddressFactory().getStackSpace().getAddress(stackOffset);
                varnodes.add(new Varnode(stackAddr, stackSize));
                continue;
            }

            Register register = program.getRegister(location);
            if (register == null) {
                throw new InvalidInputException(
                        "Unknown register '" + location + "' for language "
                                + program.getLanguage().getLanguageID()
                                + ". Use a register name from this processor, or the "
                                + "Stack[-0x10]:4 form for a stack slot.");
            }
            int regSize = size > 0 ? size : (defaultSize > 0 ? defaultSize : register.getMinimumByteSize());
            if (regSize > register.getMinimumByteSize()) {
                throw new InvalidInputException(
                        "Requested size " + regSize + " exceeds register " + register.getName()
                                + " (" + register.getMinimumByteSize() + " bytes). Split the value across "
                                + "registers with a comma, e.g. \"" + register.getName() + ":4,<other>:4\".");
            }
            varnodes.add(new Varnode(register.getAddress(), regSize));
        }
        if (varnodes.isEmpty()) {
            throw new InvalidInputException("Storage specification '" + spec + "' named no locations");
        }
        return new VariableStorage(program, varnodes.toArray(new Varnode[0]));
    }



    // ========================================================================
    // Function variables query
    // ========================================================================

    /**
     * Get detailed information about a function's variables (parameters and locals).
     * Agent-visible surface is {@code /get_functions?fields=parameters,locals}.
     */
    public Response getFunctionVariables(
            @Param(value = "function_name", description = "Function name (ignored if address is provided)", defaultValue = "") String functionName,
            @Param(value = "address", description = "Function address (hex, e.g. 6fc583f0). If provided, overrides function_name lookup.", defaultValue = "") String address,
            @Param(value = "program", defaultValue = "") Program program,
            @Param(value = "limit", description = "Max local variables to return (default 200, 0 = unlimited)", defaultValue = "200") int limit,
            @Param(value = "filter", description = "Filter locals: 'all' (default), 'needs_work' (only needs_type or needs_rename), 'named' (only non-generic names)", defaultValue = "all") String filter) {
        if ((functionName == null || functionName.isEmpty()) && (address == null || address.isEmpty())) {
            return Response.err("Either function_name or address is required");
        }

        final String filterMode = (filter != null && !filter.isEmpty()) ? filter : "all";

        final Program finalProgram = program;

        try {
            return threadingStrategy.executeRead(() -> {
                // The address, when given, overrides the name
                String ref = (address != null && !address.isEmpty()) ? address : functionName;
                ServiceUtils.FunctionOrError lookup = ServiceUtils.getFunctionOrError(finalProgram, ref);
                if (lookup.hasError()) {
                    return Response.err(lookup.message());
                }
                Function func = lookup.function();

                    // Use shared decompileFunction (uses existing cache, no forced flush)
                    // The old forced cache flush + re-decompile added 5-30s latency per call.
                    // Fresh data is ensured by decompileFunction's internal caching.
                    DecompileResults decompResults = decompileFunction(func, finalProgram);

                    Map<String, Object> data = new LinkedHashMap<>();
                    data.put("function_name", func.getName());
                    data.put("function_address", func.getEntryPoint().toString());

                    // Get parameters with pre-analysis hints
                    List<Map<String, Object>> paramsList = new ArrayList<>();
                    Parameter[] params = func.getParameters();
                    for (Parameter param : params) {
                        Map<String, Object> paramMap = new LinkedHashMap<>();
                        String pTypeName = param.getDataType().getName();
                        boolean pNeedsType = pTypeName.startsWith("undefined");
                        boolean pNeedsRename = param.getName().startsWith("param_");
                        paramMap.put("name", param.getName());
                        paramMap.put("type", pTypeName);
                        paramMap.put("ordinal", param.getOrdinal());
                        paramMap.put("storage", param.getVariableStorage().toString());
                        paramMap.put("needs_type", pNeedsType);
                        paramMap.put("needs_rename", pNeedsRename);
                        if (pNeedsType) {
                            paramMap.put("suggested_type", suggestType(pTypeName));
                        }
                        if (!pNeedsType) {
                            paramMap.put("suggested_prefix", suggestHungarianPrefix(pTypeName));
                        }
                        paramsList.add(paramMap);
                    }
                    data.put("parameters", paramsList);

                    // Get local variables and detect phantom variables
                    List<Map<String, Object>> localsList = new ArrayList<>();
                    Variable[] locals = func.getLocalVariables();

                    // Use existing decompilation results for phantom detection (no second decompile)
                    java.util.Set<String> decompVarNames = new java.util.HashSet<>();
                    if (decompResults != null && decompResults.decompileCompleted()) {
                        ghidra.program.model.pcode.HighFunction highFunc = decompResults.getHighFunction();
                        if (highFunc != null) {
                            java.util.Iterator<ghidra.program.model.pcode.HighSymbol> symbols =
                                highFunc.getLocalSymbolMap().getSymbols();
                            while (symbols.hasNext()) {
                                decompVarNames.add(symbols.next().getName());
                            }
                        }
                    }

                    int totalLocals = locals.length;
                    int filteredOut = 0;
                    int truncated = 0;

                    for (Variable local : locals) {
                        boolean isPhantom = !decompVarNames.contains(local.getName());
                        String lTypeName = local.getDataType().getName();
                        boolean lNeedsType = lTypeName.startsWith("undefined");
                        boolean lNeedsRename = local.getName().startsWith("local_") ||
                            local.getName().matches(".*Var\\d+");

                        // Apply filter
                        if ("needs_work".equals(filterMode)) {
                            if (isPhantom || (!lNeedsType && !lNeedsRename)) {
                                filteredOut++;
                                continue;
                            }
                        } else if ("named".equals(filterMode)) {
                            if (isPhantom || lNeedsRename) {
                                filteredOut++;
                                continue;
                            }
                        }

                        // Apply limit (0 = unlimited)
                        if (limit > 0 && localsList.size() >= limit) {
                            truncated++;
                            continue;
                        }

                        Map<String, Object> localMap = new LinkedHashMap<>();
                        localMap.put("name", local.getName());
                        localMap.put("type", lTypeName);
                        localMap.put("storage", local.getVariableStorage().toString());
                        localMap.put("is_phantom", isPhantom);
                        localMap.put("needs_type", lNeedsType && !isPhantom);
                        localMap.put("needs_rename", lNeedsRename && !isPhantom);
                        if (lNeedsType && !isPhantom) {
                            localMap.put("suggested_type", suggestType(lTypeName));
                        }
                        if (!lNeedsType && !isPhantom) {
                            localMap.put("suggested_prefix", suggestHungarianPrefix(lTypeName));
                        }
                        localsList.add(localMap);
                    }
                    data.put("locals", localsList);
                    data.put("total_locals", totalLocals);
                    if (filteredOut > 0) data.put("filtered_out", filteredOut);
                    if (truncated > 0) data.put("truncated", truncated);

                return Response.ok(data);
            });
        } catch (Exception e) {
            Msg.error(this, "Error getting function variables", e);
            return ServiceUtils.fail(e);
        }
    }

    /** Suggest a concrete type for an undefined Ghidra type based on size. */
    static String suggestType(String typeName) {
        if ("undefined1".equals(typeName)) return "byte";
        if ("undefined2".equals(typeName)) return "ushort";
        if ("undefined4".equals(typeName)) return "uint";
        if ("undefined8".equals(typeName)) return "ulonglong";
        return "uint"; // fallback for other undefined variants
    }

    /** Suggest a Hungarian notation prefix for a resolved type. */
    static String suggestHungarianPrefix(String typeName) {
        if (typeName == null) return "";
        String base = typeName.replace("*", "").replace("[]", "").trim();
        // Pointer types
        if (typeName.contains("*")) {
            if ("char".equals(base)) return "sz";
            if ("wchar_t".equals(base)) return "wsz";
            if ("void".equals(base)) return "p";
            return "p"; // generic pointer
        }
        // Array types
        if (typeName.contains("[")) {
            if ("byte".equals(base) || "undefined1".equals(base)) return "ab";
            if ("ushort".equals(base)) return "aw";
            if ("uint".equals(base)) return "ad";
            return "a";
        }
        // Scalar types
        switch (base) {
            case "byte": case "uchar": return "b";
            case "char": return "c";
            case "bool": case "BOOL": return "f";
            case "short": case "int16_t": return "n";
            case "ushort": case "uint16_t": case "WORD": case "wchar_t": return "w";
            case "int": case "int32_t": case "long": return "n";
            case "uint": case "uint32_t": case "ulong": case "DWORD": case "dword": return "dw";
            case "longlong": case "int64_t": return "ll";
            case "ulonglong": case "uint64_t": case "QWORD": return "qw";
            case "float": return "fl";
            case "double": return "d";
            case "void": return "";
            case "HANDLE": return "h";
            default: return "";
        }
    }

    // ========================================================================
    // Batch operations
    // ========================================================================

    /**
     * v1.5.0: Batch rename function and all its components atomically.
     */
    @McpTool(path = "/batch_rename_function_components", method = "POST", description = "Rename function and components atomically. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response batchRenameFunctionComponents(
            // Neither "function_name" nor "name" is an alias here, unlike every other
            // function-scoped tool. This route already has a `function_name` parameter
            // meaning the NEW name, so aliasing it to the selector would bind one request
            // value to two parameters; "name" goes with it because on a rename tool it
            // reads as the new name too.
            @Param(value = "function", aliases = {"address", "function_address"}, paramType = "address", source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
            @Param(value = "function_name", source = ParamSource.BODY, defaultValue = "",
                   description = "Optional new name for the function; leave empty to keep the current "
                               + "one. Unlike rename_function this writes the name directly and does NOT "
                               + "run the naming-quality gate. Namespace::Class::Method moves the function into that "
                               + "namespace, as in rename_function.") String functionName,
            @Param(value = "parameter_renames", source = ParamSource.BODY, defaultValue = "{}",
                   description = "JSON object mapping each parameter's CURRENT name to its new name. Keys "
                               + "must match exactly; an entry naming a parameter that does not exist is "
                               + "ignored silently, and parameters_renamed in the response reports how many "
                               + "actually landed.") Map<String, String> parameterRenames,
            @Param(value = "local_renames", source = ParamSource.BODY, defaultValue = "{}",
                   description = "JSON object mapping each local variable's CURRENT name to its new name, "
                               + "same rules as parameter_renames; locals_renamed reports how many "
                               + "landed.") Map<String, String> localRenames,
            @Param(value = "return_type", source = ParamSource.BODY, defaultValue = "",
                   description = "Optional new return type: a type name, a pointer (char*) or an "
                               + "array (int[4]), resolved like every other tool's type argument. A type "
                               + "that cannot be resolved refuses the whole call before anything is "
                               + "renamed.") String returnType,
            @Param(value = "program", defaultValue = "") Program program) {
        // Resolve the type before anything is written. It used to be an exact-path lookup
        // that ignored a miss, so "int" or "char*" silently left the return type unchanged
        // while the call reported success.
        DataType newReturnType = null;
        if (returnType != null && !returnType.isEmpty()) {
            newReturnType = ServiceUtils.resolveDataType(program.getDataTypeManager(), returnType);
            if (newReturnType == null) {
                return Response.err("Return type not found: '" + returnType + "'. Nothing was changed.");
            }
        }
        final DataType finalReturnType = newReturnType;
        boolean renameFunction = functionName != null && !functionName.isEmpty();

        record BatchComponentRenameOutcome(int paramsRenamed, int localsRenamed) {}

        try {
            BatchComponentRenameOutcome counts = threadingStrategy.executeWrite(program, "Batch Rename Function Components", () -> {

                int paramsRenamed = 0;
                int localsRenamed = 0;

                // Rename function
                if (renameFunction) {
                    FunctionName.parse(program, functionName).applyTo(func);
                }

                // Rename parameters
                if (parameterRenames != null && !parameterRenames.isEmpty()) {
                    Parameter[] params = func.getParameters();
                    for (Parameter param : params) {
                        String newName = parameterRenames.get(param.getName());
                        if (newName != null && !newName.isEmpty()) {
                            param.setName(newName, SourceType.USER_DEFINED);
                            paramsRenamed++;
                        }
                    }
                }

                // Rename local variables
                if (localRenames != null && !localRenames.isEmpty()) {
                    Variable[] locals = func.getLocalVariables();
                    for (Variable local : locals) {
                        String newName = localRenames.get(local.getName());
                        if (newName != null && !newName.isEmpty()) {
                            local.setName(newName, SourceType.USER_DEFINED);
                            localsRenamed++;
                        }
                    }
                }

                if (finalReturnType != null) {
                    func.setReturnType(finalReturnType, SourceType.USER_DEFINED);
                }

                return new BatchComponentRenameOutcome(paramsRenamed, localsRenamed);
            });

            return Response.ok(JsonHelper.mapOf(
                "success", true,
                "function_renamed", renameFunction,
                "parameters_renamed", counts.paramsRenamed(),
                "locals_renamed", counts.localsRenamed()
            ));
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }



    // ========================================================================
    // Function creation / deletion
    // ========================================================================

    /**
     * Delete a function at the given address.
     */
    @McpTool(path = "/delete_function", method = "POST", description = "Delete function at address. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.DESTRUCTIVE)
    public Response deleteFunctionAtAddress(
            @Param(value = "function", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") String addressStr,
            @Param(value = "program", defaultValue = "") Program program) {
        if (addressStr == null || addressStr.isEmpty()) {
            return Response.err("address parameter required");
        }

        // Resolve address before entering threading lambda
        Address addr = ServiceUtils.resolveFunctionAddress(program, addressStr);
        if (addr == null) return Response.err(ServiceUtils.getLastParseError());

        try {
            Map<String, Object> delResult = threadingStrategy.executeWrite(program, "Delete function at address", () -> {

                Function func = program.getFunctionManager().getFunctionAt(addr);
                if (func == null) {
                    throw new Refusal("No function at address: " + addressStr);
                }

                String funcName = func.getName();
                long bodySize = func.getBody().getNumAddresses();

                // FunctionManagerDB.doRemoveFunction iterates the function's own
                // tag set (a live HashMap-backed view) while removing tags from
                // that same set, throwing ConcurrentModificationException on any
                // tagged function -- confirmed via HashMap$KeyIterator.next <-
                // FunctionManagerDB.doRemoveFunction <- FunctionSymbol.delete <-
                // FunctionManagerDB.removeFunction. Detach the tags ourselves
                // first into a detached snapshot so removeFunction has nothing
                // left to iterate; func.removeTag(name) is the same call
                // removeFunctionTag already uses for this.
                List<String> detachedTags = new ArrayList<>();
                for (FunctionTag tag : new ArrayList<>(func.getTags())) {
                    detachedTags.add(tag.getName());
                }
                for (String tagName : detachedTags) {
                    func.removeTag(tagName);
                }

                program.getFunctionManager().removeFunction(addr);

                Map<String, Object> result = new LinkedHashMap<>();
                result.put("success", true);
                result.putAll(ServiceUtils.addressToJson(addr, program));
                result.put("deleted_function", funcName);
                result.put("body_size", bodySize);
                result.put("detached_tags", detachedTags);
                result.put("message", "Function '" + funcName + "' deleted at " + addr);
                return result;
            });
            return Response.ok(delResult);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Throwable e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            return Response.err("Write failed: " + msg);
        }
    }

    /**
     * Create a function at the given address.
     */
    @McpTool(path = "/create_function", method = "POST", description = "Create function at address. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response createFunctionAtAddress(
            @Param(value = "address", paramType = "address", source = ParamSource.BODY, defaultValue = "",
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Address addr,
            @Param(value = "name", source = ParamSource.BODY, defaultValue = "",
                   description = "Optional name for the new function; leave empty to keep Ghidra's "
                                + "generated FUN_<address>. Written directly, so the naming-quality gate "
                                + "does not run for new functions. Renaming an existing entry uses "
                                + "rename_function's naming-quality gate. Namespace::Class::Method puts the "
                                + "function in that namespace, creating what is missing.") String name,
            @Param(value = "disassemble_first", source = ParamSource.BODY, defaultValue = "true",
                   description = "True (the default) disassembles the entry address first when no "
                               + "instruction exists there, which is what lets you create a function over "
                                + "raw undefined bytes. False requires the address to be disassembled "
                               + "already; function creation fails otherwise.") boolean disassembleFirst,
            @Param(value = "program", defaultValue = "") Program program,
            @Param(value = "items", source = ParamSource.BODY, defaultValue = "[]", description = "Atomic batch [{address,name?},...]; existing entry functions are renamed when a name is supplied") List<Map<String, String>> functions) {
        if (functions != null && !functions.isEmpty()) {
            return BatchOperations.run(program, threadingStrategy, "Create functions", functions,
                item -> createFunctionAtAddress(item.get("address") == null ? null
                        : ServiceUtils.parseAddress(program, item.get("address")),
                    item.get("name"), disassembleFirst, program, List.of()));
        }

        if (addr == null) {
            return Response.err("address parameter required");
        }

        

        try {
            FunctionName wanted = name == null || name.isBlank() ? null : FunctionName.parse(program, name);
            Map<String, Object> data = threadingStrategy.executeWrite(program, "Create function at address", () -> {

                // Check if a function already exists at this address
                Function existing = program.getFunctionManager().getFunctionAt(addr);
                if (existing != null) {
                    if (wanted != null && !wanted.isNameOf(existing)) {
                        Response renamed = renameFunctionByAddress(existing, name, program, null, List.of());
                        if (renamed instanceof Response.Err error) {
                            throw new Refusal(error.message());
                        }
                        if (renamed instanceof Response.Ok ok && ok.data() instanceof Map<?, ?> renamedData
                                && "rejected".equals(renamedData.get("status"))) {
                            Map<String, Object> rejected = new LinkedHashMap<>();
                            renamedData.forEach((key, value) -> rejected.put(String.valueOf(key), value));
                            return rejected;
                        }
                    }
                    return new LinkedHashMap<>(JsonHelper.mapOf("status", "success", "address", addr.toString(),
                        "function_name", existing.getName(wanted != null && wanted.qualified()), "existing", true));
                }

                // Optionally disassemble first
                if (disassembleFirst) {
                    if (program.getListing().getInstructionAt(addr) == null) {
                        AddressSet addrSet = new AddressSet(addr, addr);
                        ghidra.app.cmd.disassemble.DisassembleCommand disCmd =
                            new ghidra.app.cmd.disassemble.DisassembleCommand(addrSet, null, true);
                        // No auto-analysis (#685): the function is created explicitly below, and
                        // analysis queued here would outlive a dry run's rollback.
                        disCmd.enableCodeAnalysis(false);
                        if (!disCmd.applyTo(program, ghidra.util.task.TaskMonitor.DUMMY)) {
                            throw new Refusal("Failed to disassemble at " + addr.toString() + ": " + disCmd.getStatusMsg());
                        }
                    }
                }

                // Create the function using CreateFunctionCmd
                ghidra.app.cmd.function.CreateFunctionCmd cmd =
                    new ghidra.app.cmd.function.CreateFunctionCmd(addr);
                if (!cmd.applyTo(program, ghidra.util.task.TaskMonitor.DUMMY)) {
                    throw new Refusal("Failed to create function at " + addr.toString() + ": " + cmd.getStatusMsg());
                }

                Function func = program.getFunctionManager().getFunctionAt(addr);
                if (func == null) {
                    throw new Refusal("Function creation reported success but function not found at " + addr.toString());
                }

                // Optionally rename the function
                if (wanted != null) {
                    wanted.applyTo(func);
                }

                Map<String, Object> createResult = new LinkedHashMap<>();
                createResult.put("success", true);
                createResult.putAll(ServiceUtils.addressToJson(addr, program));
                createResult.put("function_name", func.getName(wanted != null && wanted.qualified()));
                Address ep = func.getEntryPoint();
                createResult.put("entry_point", ep.toString(false));
                if (ServiceUtils.getPhysicalSpaceCount(program) > 1) {
                    createResult.put("entry_point_full", ep.toString());
                    createResult.put("entry_point_space", ep.getAddressSpace().getName());
                }
                createResult.put("body_size", func.getBody().getNumAddresses());
                createResult.put("message", "Function created successfully at " + addr);
                return createResult;
            });
            // Validate function name if one was provided
            if (wanted != null) {
                List<String> nameWarnings = NamingConventions.validateFunctionName(wanted.simpleName(), false);
                if (!nameWarnings.isEmpty()) {
                    data.put("warnings", nameWarnings);
                }
            }
            return Response.ok(data);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Throwable e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            return Response.err("Write failed: " + msg);
        }
    }



    // ========================================================================
    // Disassembly
    // ========================================================================

    /**
     * Disassemble a range of bytes at a specific address range.
     * Useful for disassembling hidden code after clearing flow overrides.
     *
     * @param startAddress Starting address in hex format (e.g., "0x6fb4ca14")
     * @param endAddress Optional ending address in hex format (exclusive)
     * @param length Optional length in bytes (alternative to endAddress)
     * @param restrictToExecuteMemory If true, restricts disassembly to executable memory (default: true)
     * @return JSON result with disassembly status
     */
    @McpTool(path = "/disassemble_bytes", method = "POST", description = "Disassemble a range of bytes. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution. Returns the disassembled instruction text (mnemonic + operands + bytes) when `include_instructions` is true (default), so callers working on custom processor definitions (#205) can read back what Ghidra produced without a follow-up call. It lays down only the instructions asked for and does not start auto-analysis: no function is created, so follow with create_function where one is wanted.", category = "function", access = ToolAccess.WRITE)
    public Response disassembleBytes(
            @Param(value = "start_address", paramType = "address", source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Address start,
            @Param(value = "end_address", paramType = "address", source = ParamSource.BODY, defaultValue = "",
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Address end,
            @Param(value = "length", source = ParamSource.BODY, defaultValue = "0",
                   description = "Number of BYTES to disassemble from start_address, as an alternative to "
                               + "end_address; end_address wins when both are given. 0 (the default) with "
                               + "no end_address auto-detects the run of undefined bytes and stops at a "
                               + "100-byte safety cap.") Integer length,
            @Param(value = "restrict_to_execute_memory", source = ParamSource.BODY, defaultValue = "true",
                   description = "True (the default) refuses to disassemble outside memory blocks marked "
                               + "executable, which stops a stray address turning data into instructions. "
                               + "Set false only for code that genuinely lives in a non-execute "
                               + "block.") boolean restrictToExecuteMemory,
            @Param(value = "include_instructions", source = ParamSource.BODY, defaultValue = "true",
                   description = "Return the disassembled instruction list (mnemonic, operands, raw bytes, address) in the response. Disable for byte ranges where you only need the success/byte-count summary.") boolean includeInstructions,
            @Param(value = "max_instructions", source = ParamSource.BODY, defaultValue = "1000",
                   description = "Cap on number of instructions returned when include_instructions is true. Protects against runaway payload for large ranges; if the actual count exceeds this, the response sets truncated=true and instructions_total reports the real count.") int maxInstructions,
            @Param(value = "program", defaultValue = "") Program program) {

        if (start == null) {
            return Response.err("start_address parameter required");
        }

        final Address resolvedEnd = end;

        try {
            Msg.debug(this, "disassembleBytes: Starting disassembly at " + start.toString() +
                     (length != null ? " with length " + length : "") +
                     (end != null ? " to " + end.toString() : ""));

            Map<String, Object> resultData = threadingStrategy.executeWrite(program, "Disassemble Bytes", () -> {
                    // Determine end address
                    Address rangeEnd;
                    if (resolvedEnd != null) {
                        // Make end address inclusive for AddressSet
                        try {
                            rangeEnd = resolvedEnd.subtract(1);
                        } catch (Exception e) {
                            throw new Refusal("End address calculation failed: " + e.getMessage());
                        }
                    } else if (length != null && length > 0) {
                        // Use length to calculate end address
                        try {
                            rangeEnd = start.add(length - 1);
                        } catch (Exception e) {
                            throw new Refusal("End address calculation from length failed: " + e.getMessage());
                        }
                    } else {
                        // Auto-detect length (scan until we hit existing code/data)
                        Listing listing = program.getListing();
                        Address current = start;
                        int maxBytes = 100; // Safety limit
                        int count = 0;

                        while (count < maxBytes) {
                            CodeUnit cu = listing.getCodeUnitAt(current);

                            // Stop if we hit an existing instruction
                            if (cu instanceof Instruction) {
                                break;
                            }

                            // Stop if we hit defined data
                            if (cu instanceof Data && ((Data) cu).isDefined()) {
                                break;
                            }

                            count++;
                            try {
                                current = current.add(1);
                            } catch (Exception e) {
                                break;
                            }
                        }

                        if (count == 0) {
                            throw new Refusal("No undefined bytes found at address (already disassembled or defined data)");
                        }

                        // rangeEnd is now one past the last undefined byte
                        try {
                            rangeEnd = current.subtract(1);
                        } catch (Exception e) {
                            rangeEnd = current;
                        }
                    }

                    // Create address set
                    AddressSet addressSet = new AddressSet(start, rangeEnd);
                    long numBytes = addressSet.getNumAddresses();

                    // Execute disassembly
                    DisassembleCommand cmd =
                        new DisassembleCommand(addressSet, null, restrictToExecuteMemory);

                    cmd.setSeedContext(null);
                    cmd.setInitialContext(null);
                    // No auto-analysis (#685). By default DisassembleCommand submits every new
                    // instruction to the program's AutoAnalysisManager and, for a contiguous
                    // range, can start that analysis on this request thread. Under dry_run the
                    // rollback removed the code but the queued Function/Purge tasks still ran,
                    // and their transactions made the next dry run refuse. This tool lays down
                    // exactly the bytes asked for; creating functions is create_function's job.
                    // Every DisassembleCommand site does the same; DisassemblyNeverQueuesAnalysisTest
                    // holds them to it.
                    cmd.enableCodeAnalysis(false);

                    if (cmd.applyTo(program, ghidra.util.task.TaskMonitor.DUMMY)) {
                        // Success - build result
                        Msg.debug(this, "disassembleBytes: Successfully disassembled " + numBytes + " byte(s) from " + start + " to " + rangeEnd);
                        Map<String, Object> result = new java.util.LinkedHashMap<>();
                        result.put("success", true);
                        result.put("start_address", start.toString());
                        result.put("end_address", rangeEnd.toString());
                        result.put("bytes_disassembled", numBytes);
                        result.put("message", "Successfully disassembled " + numBytes + " byte(s)");

                        // Issue #205: surface the actual instruction text so
                        // callers working on custom processor definitions can
                        // read back what Ghidra produced without a follow-up
                        // /disassemble_function call.
                        if (includeInstructions) {
                            List<Map<String, Object>> instructions = new java.util.ArrayList<>();
                            int truncatedLimit = Math.max(1, maxInstructions);
                            int totalCount = 0;
                            Listing listing = program.getListing();
                            ghidra.program.model.listing.InstructionIterator instIter =
                                listing.getInstructions(addressSet, true);
                            while (instIter.hasNext()) {
                                ghidra.program.model.listing.Instruction inst = instIter.next();
                                totalCount++;
                                if (instructions.size() < truncatedLimit) {
                                    Map<String, Object> instJson = new java.util.LinkedHashMap<>();
                                    instJson.put("address", inst.getAddress().toString());
                                    instJson.put("mnemonic", inst.getMnemonicString());
                                    // Operands joined with comma to match the
                                    // visible listing format users see in the GUI.
                                    String[] operands = new String[inst.getNumOperands()];
                                    for (int i = 0; i < operands.length; i++) {
                                        operands[i] = inst.getDefaultOperandRepresentation(i);
                                    }
                                    instJson.put("operands", String.join(", ", operands));
                                    instJson.put("length", inst.getLength());
                                    // Raw bytes as lowercase hex string for
                                    // emulator / encoder verification.
                                    try {
                                        byte[] bytes = inst.getBytes();
                                        StringBuilder hex = new StringBuilder(bytes.length * 2);
                                        for (byte b : bytes) {
                                            hex.append(String.format("%02x", b));
                                        }
                                        instJson.put("bytes", hex.toString());
                                    } catch (Exception e) {
                                        instJson.put("bytes", null);
                                    }
                                    instructions.add(instJson);
                                }
                            }
                            result.put("instructions", instructions);
                            result.put("instructions_total", totalCount);
                            if (totalCount > instructions.size()) {
                                result.put("truncated", true);
                                result.put("truncation_note", "max_instructions=" + truncatedLimit
                                    + " reached; raise the cap to get the rest.");
                            } else {
                                result.put("truncated", false);
                            }
                        }
                        return result;
                    }
                    throw new Refusal("Disassembly failed: " + cmd.getStatusMsg());
            });

            Msg.debug(this, "disassembleBytes: Returning success response");
            return Response.ok(resultData);
        } catch (Refusal r) {
            return Response.err(r.getMessage());
        } catch (Throwable e) {
            String msg = ServiceUtils.failureMessage(e);
            Msg.error(this, "disassembleBytes: Exception in outer try block", e);
            return Response.err(msg);
        }
    }

    



    // ========================================================================
    // Clear Flow and Repair
    // ========================================================================

    /** Command failure inside the write transaction; thrown so executeWrite rolls back. */
    private static final class ClearFlowFailedException extends RuntimeException {
        ClearFlowFailedException(String message) {
            super(message);
        }
    }

    @McpTool(path = "/clear_flow_and_repair", method = "POST",
             description = "Run Ghidra's GUI 'Clear Flow and Repair' action on a seed range: clears instruction flow reachable from the seed, then repairs function bodies and re-disassembles retained flow (ClearFlowAndRepairCmd with clear_data=false, clear_labels=false, repair=true). Use to rebuild regions whose flow was created under wrong assumptions, e.g. a function truncated while a callee was incorrectly marked non-returning. The command follows control flow BEYOND the seed range; the reported observations are seed-local only and do not describe everything the command changed. The flow traversal is not cancellable — a very large connected flow can hold the write lock until it completes. Ghidra treats a seed with exactly one candidate flow start (an instruction that is neither a function entry nor reached by fallthrough from inside the seed) as the flow being intentionally removed and does not reseed that start during repair; consequently, applying this action to otherwise healthy flow can clear code, matching the GUI action's behavior. The response's seed_range.end_address_exclusive is null when the seed ends at its address space's maximum address, since that boundary has no representable exclusive successor. Results are reachability-dependent and the command is not idempotent: some damaged regions may require more than one application to rebuild, while applying it again to healthy flow can clear code — inspect the before/after observations and resulting disassembly after every call.",
             category = "function", access = ToolAccess.DESTRUCTIVE)
    public Response clearFlowAndRepair(
            @Param(value = "start_address", paramType = "address", source = ParamSource.BODY,
                   description = "Seed start. Accepts 0x<hex> (default space) or <space>:<hex> (e.g., mem:1000). "
                               + "Use get_address_spaces first on multi-space programs.") Address start,
            @Param(value = "end_address", paramType = "address", source = ParamSource.BODY, defaultValue = "",
                   description = "Exclusive seed end (consistent with disassemble_bytes). Must be in the same "
                               + "address space as start_address and strictly greater. Omitted: one-address seed; "
                               + "the command still follows flow from there like clicking one address in the GUI.") Address end,
            @Param(value = "program", defaultValue = "") Program program) {

        if (start == null) {
            return Response.err("start_address parameter required");
        }
        Address seedEnd = start;
        if (end != null) {
            if (!end.getAddressSpace().equals(start.getAddressSpace())) {
                return Response.err("end_address must be in the same address space as start_address");
            }
            if (end.compareTo(start) <= 0) {
                return Response.err("end_address must be greater than start_address (end_address is exclusive)");
            }
            seedEnd = end.subtract(1);
        }

        final AddressSet seed = new AddressSet(start, seedEnd);

        // Computed before the transaction: a seed ending at the address-space maximum has no
        // representable exclusive end.
        String endExclusive;
        try {
            endExclusive = seedEnd.add(1).toString();
        } catch (AddressOutOfBoundsException e) {
            endExclusive = null;
        }
        final String endExclusiveStr = endExclusive;

        try {
            Map<String, Object> data = threadingStrategy.executeWrite(program, "Clear Flow and Repair", () -> {
                Listing listing = program.getListing();
                long instructionsBefore = countInstructionsIn(listing, seed);
                List<Map<String, Object>> functionsBefore = snapshotFunctionsOverlapping(program, seed);

                rejectDestructiveNoReturnBoundaries(program, listing, seed);
                redisassembleStaleNoReturnCalls(program, listing, seed);
                rejectDestructiveNoReturnBoundaries(program, listing, seed);

                ClearFlowAndRepairCmd cmd = new ClearFlowAndRepairCmd(seed, false, false, true);
                if (!cmd.applyTo(program, ghidra.util.task.TaskMonitor.DUMMY)) {
                    String status = cmd.getStatusMsg();
                    throw new ClearFlowFailedException(status != null && !status.isBlank()
                            ? status : "Clear Flow and Repair returned false without a status message");
                }
                rejectDestructiveNoReturnBoundaries(program, listing, seed);

                long instructionsAfter = countInstructionsIn(listing, seed);
                List<Map<String, Object>> functionsAfter = snapshotFunctionsOverlapping(program, seed);

                Map<String, Object> result = new LinkedHashMap<>();
                result.put("success", true);
                Map<String, Object> seedRange = new LinkedHashMap<>();
                seedRange.put("start_address", start.toString());
                seedRange.put("end_address_exclusive", endExclusiveStr);
                result.put("seed_range", seedRange);
                result.put("repair", true);
                result.put("clear_data", false);
                result.put("clear_labels", false);
                Map<String, Object> observations = new LinkedHashMap<>();
                observations.put("instructions_in_seed_before", instructionsBefore);
                observations.put("instructions_in_seed_after", instructionsAfter);
                observations.put("instruction_count_delta_in_seed", instructionsAfter - instructionsBefore);
                observations.put("functions_intersecting_seed_before", functionsBefore);
                observations.put("functions_intersecting_seed_after", functionsAfter);
                observations.put("noreturn_call_boundaries_in_seed",
                    snapshotUndefinedNoReturnBoundaries(program, listing, seed));
                result.put("observations", observations);
                return result;
            });
            return Response.ok(data);
        } catch (ClearFlowFailedException e) {
            return ServiceUtils.fail(e);
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }

    private static void redisassembleStaleNoReturnCalls(Program program, Listing listing,
                                                        AddressSetView seed) {
        List<Address> staleCalls = new ArrayList<>();
        InstructionIterator instructions = listing.getInstructions(seed, true);
        while (instructions.hasNext()) {
            Instruction instruction = instructions.next();
            if (instruction.getFlowOverride() != FlowOverride.CALL_RETURN ||
                instruction.isFallThroughOverridden() || !isOriginalCall(instruction)) {
                continue;
            }

            Address[] flows = instruction.getFlows();
            if (flows.length != 1) {
                continue;
            }
            Function target = program.getFunctionManager().getFunctionAt(flows[0]);
            if (target != null && !calleeStopsFallthrough(program, target)) {
                staleCalls.add(instruction.getAddress());
            }
        }

        for (Address address : staleCalls) {
            Instruction instruction = listing.getInstructionAt(address);
            if (instruction == null || instruction.getFlowOverride() != FlowOverride.CALL_RETURN) {
                continue;
            }

            listing.clearCodeUnits(address, instruction.getMaxAddress(), false);
            DisassembleCommand disassemble = new DisassembleCommand(address, seed, true);
            disassemble.enableCodeAnalysis(false);
            boolean success = disassemble.applyTo(program, ghidra.util.task.TaskMonitor.DUMMY);
            Instruction repaired = listing.getInstructionAt(address);
            if (!success || repaired == null || repaired.getFlowOverride() == FlowOverride.CALL_RETURN) {
                String status = disassemble.getStatusMsg();
                throw new ClearFlowFailedException(status != null && !status.isBlank()
                        ? status : "Failed to re-disassemble stale no-return call at " + address);
            }
        }
    }

    private static void rejectDestructiveNoReturnBoundaries(Program program, Listing listing,
                                                              AddressSetView seed) {
        List<Map<String, Object>> boundaries = new ArrayList<>();
        InstructionIterator instructions = listing.getInstructions(seed, true);
        while (instructions.hasNext()) {
            Instruction call = instructions.next();
            Function target = getDirectCallTarget(program, call);
            Address next = getSequentialAddress(call);
            if (target == null || next == null || call.isFallThroughOverridden() ||
                !calleeStopsFallthrough(program, target) || listing.getInstructionAt(next) == null ||
                hasIndependentEntry(program, listing, call, next)) {
                continue;
            }
            boundaries.add(snapshotNoReturnBoundary(call, target, next));
        }
        if (!boundaries.isEmpty()) {
            throw new ClearFlowFailedException(
                "Repair would delete defined continuation after no-return call(s): " + boundaries);
        }
    }

    private static List<Map<String, Object>> snapshotUndefinedNoReturnBoundaries(
            Program program, Listing listing, AddressSetView seed) {
        List<Map<String, Object>> boundaries = new ArrayList<>();
        InstructionIterator instructions = listing.getInstructions(seed, true);
        while (instructions.hasNext()) {
            Instruction call = instructions.next();
            Function target = getDirectCallTarget(program, call);
            Address next = getSequentialAddress(call);
            if (target != null && next != null && calleeStopsFallthrough(program, target) &&
                listing.getInstructionAt(next) == null) {
                boundaries.add(snapshotNoReturnBoundary(call, target, next));
            }
        }
        return boundaries;
    }

    private static Function getDirectCallTarget(Program program, Instruction instruction) {
        if (!isOriginalCall(instruction)) {
            return null;
        }
        Address[] flows = instruction.getFlows();
        if (flows.length != 1) {
            return null;
        }
        return program.getFunctionManager().getFunctionAt(flows[0]);
    }

    private static boolean isOriginalCall(Instruction instruction) {
        return instruction.getPrototype().getFlowType(instruction.getInstructionContext()).isCall();
    }

    private static boolean calleeStopsFallthrough(Program program, Function target) {
        if (target.hasNoReturn()) {
            return true;
        }
        String callFixup = target.getCallFixup();
        if (callFixup == null || callFixup.isEmpty()) {
            return false;
        }
        InjectPayload payload = program.getCompilerSpec().getPcodeInjectLibrary()
            .getPayload(InjectPayload.CALLFIXUP_TYPE, callFixup);
        return payload != null && !payload.isFallThru();
    }

    private static Address getSequentialAddress(Instruction instruction) {
        try {
            return instruction.getAddress().addNoWrap(instruction.getDefaultFallThroughOffset());
        }
        catch (AddressOverflowException e) {
            return null;
        }
    }

    private static boolean hasIndependentEntry(Program program, Listing listing,
                                                Instruction call, Address next) {
        Address fallFrom = listing.getInstructionAt(next).getFallFrom();
        if (fallFrom != null && !fallFrom.equals(call.getAddress())) {
            return true;
        }
        ReferenceIterator references = program.getReferenceManager().getReferencesTo(next);
        while (references.hasNext()) {
            Reference reference = references.next();
            if (reference.getReferenceType().isFlow() &&
                !reference.getFromAddress().equals(call.getAddress())) {
                return true;
            }
        }
        if (program.getFunctionManager().getFunctionAt(next) != null ||
            program.getSymbolTable().isExternalEntryPoint(next)) {
            return true;
        }
        Symbol symbol = program.getSymbolTable().getPrimarySymbol(next);
        return symbol != null && symbol.getSource() != SourceType.DEFAULT;
    }

    private static Map<String, Object> snapshotNoReturnBoundary(Instruction call, Function target,
                                                                 Address next) {
        Map<String, Object> boundary = new LinkedHashMap<>();
        boundary.put("call_address", call.getAddress().toString());
        boundary.put("callee_address", target.getEntryPoint().toString());
        boundary.put("callee_name", target.getName());
        boundary.put("callee_is_thunk", target.isThunk());
        Function thunked = target.getThunkedFunction(false);
        boundary.put("thunked_function", thunked != null ? thunked.getEntryPoint().toString() : null);
        boundary.put("next_address", next.toString());
        return boundary;
    }

    private static long countInstructionsIn(Listing listing, AddressSetView set) {
        long count = 0;
        for (InstructionIterator it = listing.getInstructions(set, true); it.hasNext(); it.next()) {
            count++;
        }
        return count;
    }

    /** Immutable name/entry snapshots, entry-ascending; Function objects must not outlive the transaction. */
    private static List<Map<String, Object>> snapshotFunctionsOverlapping(Program program, AddressSetView set) {
        List<Function> funcs = new ArrayList<>();
        java.util.Iterator<Function> it = program.getFunctionManager().getFunctionsOverlapping(set);
        while (it.hasNext()) {
            funcs.add(it.next());
        }
        funcs.sort(java.util.Comparator.comparing(Function::getEntryPoint));
        List<Map<String, Object>> out = new ArrayList<>(funcs.size());
        for (Function f : funcs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", f.getName());
            m.put("entry", f.getEntryPoint().toString());
            out.add(m);
        }
        return out;
    }

    // ========================================================================
    // Batch Variable Rename
    // ========================================================================

    /**
     * Batch rename variables with partial success reporting and fallback.
     * Falls back to individual operations if batch operations fail due to decompilation issues.
     *
     * @param functionAddress The address of the function containing the variables
     * @param variableRenames Map of old variable names to new names
     * @param forceIndividual If true, skip batch mode and use individual renames
     * @return JSON result with rename status
     */
    @McpTool(path = "/rename_variables", method = "POST", description = "Rename multiple variables atomically. On programs with multiple address spaces (e.g., embedded targets), prefix addresses with the space name (mem:1000) to avoid ambiguous resolution.", category = "function", access = ToolAccess.WRITE)
    public Response batchRenameVariables(
            @Param(value = "function", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Address in the program. Accepts 0x<hex> (default space) or <space>:<hex> "
                               + "(e.g., mem:1000, code:ff00). Note: some programs — particularly "
                               + "embedded/microcontroller targets — are not address-space-agnostic; "
                               + "use get_address_spaces to discover spaces before assuming a plain hex "
                               + "address is unambiguous.") Function func,
@Param(value = "variable_renames", source = ParamSource.BODY,
                   description = "JSON object mapping each variable's CURRENT decompiler name to its new "
                               + "name. Matching happens against the decompiler's high-level symbols, so "
                               + "use the names get_functions reports (parameters, locals, decompiled_code), not "
                               + "the raw listing's.") Map<String, String> variableRenames,
            
@Param(value = "force_individual", source = ParamSource.BODY, defaultValue = "false",
                   description = "Skip the batched decompiler path and rename each variable on its own via "
                               + "HighFunctionDBUtil. Slower, but it does not commit parameters to the database "
                               + "or suppress events, and it reports per-variable failures instead of losing the "
                               + "whole batch. Use it when the batch path fails or renames the wrong symbol; the "
                               + "response carries \"method\": \"individual\".") boolean forceIndividual,
            
@Param(value = "program", defaultValue = "") Program program) {
        // force_individual asks for exactly the routine the batch path falls back
        // to on failure (line ~3466). Dispatch straight there instead of running
        // the batch attempt first -- otherwise the flag promises "skip batch mode"
        // and delivers batch mode, which is what it did until now.
        if (forceIndividual && variableRenames != null && !variableRenames.isEmpty()) {
            return batchRenameVariablesIndividual(func, variableRenames, program);
        }

        record BatchRenameOutcome(Response fallback, String error, int renamed, int failed,
                                  List<String> errors, List<String> warnings) {}

        try {
            BatchRenameOutcome outcome = threadingStrategy.executeWrite(program, "Batch Rename Variables", () -> {
                WriteTx eventTx = WriteTx.begin(program, "Suppress Events");
                program.flushEvents();
                boolean batchSuccess = false;
                int variablesRenamed = 0;
                int variablesFailed = 0;
                List<String> errors = new ArrayList<>();
                List<String> warnings = new ArrayList<>();
                Response fallbackResult = null;
                String errorRef = null;

                try {

                    if (func == null) {
                    throw new Refusal("No function at address");
                    }

                    if (variableRenames != null && !variableRenames.isEmpty()) {
                        // Use decompiler to access SSA variables (the ones that appear in decompiled code)
                        DecompInterface decomp = null;
                        try {
                            decomp = ServiceUtils.createConfiguredDecompiler(program);

                            DecompileResults decompResult = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_SECONDS, new ConsoleTaskMonitor());
                            if (decompResult != null && decompResult.decompileCompleted()) {
                                HighFunction highFunction = decompResult.getHighFunction();
                                if (highFunction != null) {
                                    LocalSymbolMap localSymbolMap = highFunction.getLocalSymbolMap();
                                    if (localSymbolMap != null) {
                                        // Check for name conflicts first
                                        Set<String> existingNames = new HashSet<>();
                                        Iterator<HighSymbol> checkSymbols = localSymbolMap.getSymbols();
                                        while (checkSymbols.hasNext()) {
                                            existingNames.add(checkSymbols.next().getName());
                                        }

                                        // Validate no conflicts
                                        for (Map.Entry<String, String> entry : variableRenames.entrySet()) {
                                            String newName = entry.getValue();
                                            if (!entry.getKey().equals(newName) && existingNames.contains(newName)) {
                                                variablesFailed++;
                                                errors.add("Variable name '" + newName + "' already exists in function");
                                            }
                                        }

                                        // Commit parameters if needed
                                        boolean commitRequired = false;
                                        Iterator<HighSymbol> symbols = localSymbolMap.getSymbols();
                                        if (symbols.hasNext()) {
                                            HighSymbol firstSymbol = symbols.next();
                                            commitRequired = checkFullCommit(firstSymbol, highFunction);
                                        }

                                        if (commitRequired) {
                                            HighFunctionDBUtil.commitParamsToDatabase(highFunction, false,
                                                ReturnCommitOption.NO_COMMIT, func.getSignatureSource());
                                        }

                                        // PATH 1: Rename SSA variables from LocalSymbolMap (decompiler variables)
                                        Set<String> renamedVars = new HashSet<>();
                                        // hungarianWarnings collected into shared 'warnings' list
                                        Iterator<HighSymbol> renameSymbols = localSymbolMap.getSymbols();
                                        while (renameSymbols.hasNext()) {
                                            HighSymbol symbol = renameSymbols.next();
                                            String oldName = symbol.getName();
                                            String newName = variableRenames.get(oldName);

                                            if (newName != null && !newName.isEmpty() && !oldName.equals(newName)) {
                                                try {
                                                    HighFunctionDBUtil.updateDBVariable(
                                                        symbol,
                                                        newName,
                                                        null,
                                                        SourceType.USER_DEFINED
                                                    );
                                                    variablesRenamed++;
                                                    renamedVars.add(oldName);
                                                    // Validate Hungarian prefix against type
                                                    String varType = symbol.getDataType().getName();
                                                    String hw = NamingConventions.validateHungarianPrefix(newName, varType);
                                                    if (hw != null) warnings.add(hw);
                                                } catch (Exception e) {
                                                    variablesFailed++;
                                                    errors.add("Failed to rename SSA variable " + oldName + " to " + newName + ": " + e.getMessage());
                                                }
                                            }
                                        }

                                        // PATH 2: Rename storage-based variables from Function.getAllVariables()
                                        try {
                                            Variable[] allVars = func.getAllVariables();
                                            for (Variable var : allVars) {
                                                String oldName = var.getName();
                                                String newName = variableRenames.get(oldName);

                                                if (newName != null && !newName.isEmpty() && !oldName.equals(newName) && !renamedVars.contains(oldName)) {
                                                    try {
                                                        var.setName(newName, SourceType.USER_DEFINED);
                                                        variablesRenamed++;
                                                        renamedVars.add(oldName);
                                                    } catch (Exception e) {
                                                        variablesFailed++;
                                                        errors.add("Failed to rename storage variable " + oldName + " to " + newName + ": " + e.getMessage());
                                                    }
                                                }
                                            }
                                        } catch (Exception e) {
                                            Msg.warn(this, "Storage variable rename encountered error: " + e.getMessage());
                                        }
                                    } else {
                                        errors.add("Failed to get LocalSymbolMap from decompiler");
                                    }
                                } else {
                                    errors.add("Failed to get HighFunction from decompiler");
                                }
                            } else {
                                errors.add("Decompilation failed or did not complete");
                            }
                        } finally {
                            if (decomp != null) {
                                try { decomp.dispose(); } catch (Exception ignored) {}
                            }
                        }
                    }

                    batchSuccess = true;
                } catch (Refusal r) {
                    throw r;
                } catch (Exception e) {
                    // If batch operation fails, try individual operations as fallback
                    Msg.warn(this, "Batch rename variables failed, attempting individual operations: " + e.getMessage());
                    try {
                        // Try individual operations (transactions will be closed in finally)
                        fallbackResult = batchRenameVariablesIndividual(func, variableRenames, program);
                    } catch (Exception fallbackE) {
                        errorRef = "Batch operation failed and fallback also failed: " + ServiceUtils.failureMessage(e);
                        Msg.error(this, "Both batch and individual rename operations failed", e);
                    }
                } finally {
                    // ALWAYS close transactions — nested transactions must be closed inner-first
                    eventTx.end(batchSuccess);
                    program.flushEvents();
                }
                return new BatchRenameOutcome(fallbackResult, errorRef, variablesRenamed, variablesFailed, errors, warnings);
            });

            if (outcome.fallback() != null) {
                return outcome.fallback();
            }

            if (outcome.error() != null) {
                return Response.err(outcome.error());
            }

            Map<String, Object> resultMap = new LinkedHashMap<>();
            resultMap.put("success", true);
            resultMap.put("method", "batch");
            resultMap.put("variables_renamed", outcome.renamed());
            resultMap.put("variables_failed", outcome.failed());
            if (!outcome.errors().isEmpty()) {
                resultMap.put("errors", outcome.errors());
            }
            if (!outcome.warnings().isEmpty()) {
                resultMap.put("warnings", outcome.warnings());
            }
            return Response.ok(resultMap);
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }



    private record StackVariablePlan(int offset, String name, DataType type, Variable target,
            List<Variable> overlaps, boolean create, boolean nameRequested, boolean typeRequested) {}

    private static boolean stackOverlap(Variable variable, int offset, int length) {
        return variable.isStackVariable() && (long) variable.getStackOffset() < (long) offset + length
            && (long) offset < (long) variable.getStackOffset() + variable.getLength();
    }

    /** Validate the entire interval, not just the byte at the requested offset. */
    private static StackVariablePlan planStackVariable(Program program, Function func, String key,
            Map<String, String> spec, List<StackVariablePlan> staged, List<String> warnings)
            throws InvalidInputException {
        if (!key.matches("Stack\\[[^\\]]+\\](?::[0-9]+)?")) throw new InvalidInputException("Invalid stack storage: " + key);
        Integer offset = parseStackOffset(key);
        if (offset == null) throw new InvalidInputException("Invalid stack offset: " + key);
        if (func.getStackFrame() == null) throw new InvalidInputException("No stack frame for function");
        boolean create = Boolean.parseBoolean(spec.get("create"));
        boolean replace = Boolean.parseBoolean(spec.get("replace"));
        Variable target = null;
        for (Variable local : func.getLocalVariables()) {
            if (local.isStackVariable() && local.getStackOffset() == offset) { target = local; break; }
        }
        if (!create && target == null) throw new InvalidInputException("Variable not found: " + key + "; use create:true with name and type");
        if (replace && !create) throw new InvalidInputException("replace:true requires create:true");
        String name = spec.get("name");
        String typeName = spec.get("type");
        if (create && (name == null || typeName == null)) throw new InvalidInputException("Creating a local requires name and type");
        if (name == null) name = target.getName();
        ghidra.program.model.symbol.SymbolUtilities.validateName(name);
        if (typeName != null && (typeName.startsWith("undefined")
                || NamingConventions.isUndefinedToUndefined("undefined", typeName))) {
            throw new InvalidInputException("Rejected: new type '" + typeName + "' is still undefined");
        }
        DataType type = typeName == null ? target.getDataType()
            : ServiceUtils.resolveDataType(program.getDataTypeManager(), typeName);
        if (type == null || type.getLength() <= 0) throw new InvalidInputException("Unknown or unsized type: " + typeName);
        long endOffset = (long) offset + type.getLength() - 1;
        if (endOffset > Integer.MAX_VALUE) throw new InvalidInputException("Stack interval exceeds offset range");
        // An unoccupied parameter slot is still a parameter slot: createVariable
        // would insert a parameter there and enable custom storage. Check both ends
        // before removing locals, including intervals that cross the frame boundary.
        StackFrame frame = func.getStackFrame();
        if (frame.isParameterOffset(offset) || frame.isParameterOffset((int) endOffset)) {
            throw new InvalidInputException("Stack interval enters the parameter region: " + key);
        }
        String warning = NamingConventions.validateHungarianPrefix(name, type.getName());
        if (warning != null) warnings.add(warning);
        for (Parameter parameter : func.getParameters()) {
            if (stackOverlap(parameter, offset, type.getLength())) throw new InvalidInputException("Stack storage overlaps parameter " + parameter.getName());
            if (name.equals(parameter.getName())) throw new InvalidInputException("Variable name already exists: " + name);
        }
        List<Variable> overlaps = new ArrayList<>();
        for (Variable local : func.getLocalVariables()) {
            boolean overlap = stackOverlap(local, offset, type.getLength());
            if (overlap && (create || local != target)) {
                if (!replace) throw new InvalidInputException("Stack storage already occupied; pass create:true, replace:true to replace locals");
                overlaps.add(local);
            }
            if (name.equals(local.getName()) && local != target && !overlaps.contains(local)) {
                throw new InvalidInputException("Variable name already exists: " + name);
            }
        }
        for (StackVariablePlan plan : staged) {
            if (name.equals(plan.name()) || ((long) offset < (long) plan.offset() + plan.type().getLength()
                    && (long) plan.offset() < (long) offset + type.getLength())) {
                throw new InvalidInputException("Conflicting stack variable requests: " + key);
            }
        }
        return new StackVariablePlan(offset, name, type, target, overlaps, create,
            spec.containsKey("name"), spec.containsKey("type"));
    }

    @McpTool(path = "/set_variables", method = "POST",
            description = "Set types and names for multiple variables in a single transaction. Named-variable types are applied before renames. "
                        + "Stack-local names are validated for naming syntax; Hungarian prefix/type mismatches produce warnings. "
                        + "Create stack locals using a Stack[-0x8] key and {name,type,create:true,replace:false}. "
                        + "replace:true replaces overlapping locals after validation. Stack operations are local-only: "
                        + "intervals entering the parameter region or overlapping parameters are refused, even in empty slots. "
                        + "Mixed stack/named batches roll back entirely on any named type, rename, or decompilation error. "
                        + "On programs with multiple address spaces, prefix addresses with the space name.",
            category = "function", access = ToolAccess.WRITE)
    public Response setVariables(
            @Param(value = "function", paramType = Param.FUNCTION_REF, source = ParamSource.BODY,
                   description = "Function name or any address within the function (entry point address)") Function func,
            @Param(value = "variables", source = ParamSource.BODY, fieldsJson = true,
                   description = "JSON object mapping old variable names to {name, type} objects. "
                               + "Both fields optional: omit 'type' to rename only, omit 'name' to retype only. "
                               + "Stack[offset] keys (signed decimal or hex, optional :size) select storage. "
                               + "For missing locals require name, type, create:true; replace:true permits overlapping locals. "
                               + "Example: {\"local_8\": {\"name\": \"dwFlags\", \"type\": \"uint\"}, \"local_c\": {\"type\": \"int\"}}") String variablesJson,
            @Param(value = "program", defaultValue = "") Program program) {

        if (func == null) {
            return Response.err("function is required");
        }

        // Parse the variables JSON into a map of oldName -> {name?, type?}.
        // Tolerant of three worker shapes:
        //   1. {"local_8": {"name": "dwFlags", "type": "uint"}}  (canonical)
        //   2. {"local_8": "dwFlags"}                              (rename-only)
        //   3. {"local_8": ["dwFlags", "uint"]}                    (positional)
        // Anything else gets a structured error explaining the canonical shape
        // — workers in production logs hit the cast at oldName→ArrayList /
        //   oldName→String paths and the cryptic "cannot be cast" message
        //   was unrecoverable.
        Map<String, Map<String, String>> variables;
        try {
            Object rawParsed;
            // variablesJson can arrive as either a JSON-encoded string OR an
            // already-parsed object/array. parseJson handles the string case;
            // for non-string raw input we already have it.
            try {
                rawParsed = JsonHelper.parseJson(variablesJson);
            } catch (Exception ignored) {
                rawParsed = variablesJson;
            }
            if (!(rawParsed instanceof Map)) {
                return Response.err("variables must be a JSON object mapping oldName to "
                        + "{name?, type?}. Got: " + rawParsed.getClass().getSimpleName()
                        + ". Example: {\"local_8\": {\"name\": \"dwFlags\", \"type\": \"uint\"}, "
                        + "\"local_c\": {\"type\": \"int\"}}");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> raw = (Map<String, Object>) rawParsed;
            variables = new LinkedHashMap<>();
            for (Map.Entry<String, Object> entry : raw.entrySet()) {
                Object value = entry.getValue();
                Map<String, String> spec = new LinkedHashMap<>();
                if (value instanceof Map<?, ?> mapVal) {
                    if (mapVal.containsKey("name")) spec.put("name", String.valueOf(mapVal.get("name")));
                    if (mapVal.containsKey("type")) spec.put("type", String.valueOf(mapVal.get("type")));
                    for (String flag : List.of("create", "replace")) {
                        if (mapVal.containsKey(flag)) {
                            if (!(mapVal.get(flag) instanceof Boolean)) {
                                return Response.err("variables['" + entry.getKey() + "']." + flag + " must be boolean");
                            }
                            spec.put(flag, String.valueOf(mapVal.get(flag)));
                        }
                    }
                } else if (value instanceof String strVal) {
                    // Shape 2: {"local_8": "dwFlags"} — rename-only shorthand.
                    if (!strVal.isEmpty()) spec.put("name", strVal);
                } else if (value instanceof List<?> listVal) {
                    // Shape 3: {"local_8": ["dwFlags", "uint"]} — positional.
                    if (listVal.size() >= 1 && listVal.get(0) != null) {
                        spec.put("name", String.valueOf(listVal.get(0)));
                    }
                    if (listVal.size() >= 2 && listVal.get(1) != null) {
                        spec.put("type", String.valueOf(listVal.get(1)));
                    }
                } else if (value != null) {
                    return Response.err("variables['" + entry.getKey() + "'] must be an object "
                            + "({\"name\": ..., \"type\": ...}), a string (rename-only), or a "
                            + "[name, type] array. Got: " + value.getClass().getSimpleName()
                            + ". Example: {\"" + entry.getKey() + "\": {\"name\": \"dwFlags\", \"type\": \"uint\"}}");
                }
                variables.put(entry.getKey(), spec);
            }
        } catch (Exception e) {
            return Response.err("Invalid variables JSON: " + e.getMessage()
                    + ". Expected: {\"local_8\": {\"name\": \"dwFlags\", \"type\": \"uint\"}}");
        }

        // Empty variables map is a no-op success — matches set_global's convention.
        // Workers reach this state when their analysis concludes nothing needs
        // changing; rejecting forces error-handling that the worker can't recover
        // from. Returning a success-shaped no-op lets the worker move on.
        if (variables.isEmpty()) {
            return Response.ok(JsonHelper.mapOf(
                "success", true,
                "types_set", 0,
                "names_set", 0,
                "failed", 0,
                "message", "No variables to set (empty payload)"));
        }

        record SetVariablesOutcome(int typesSet, int namesSet, int failed,
                                   List<String> warnings, List<String> errors) {}
        SetVariablesOutcome outcome;
        boolean ambient = program != null && program.getCurrentTransactionInfo() != null;
        try {
            outcome = threadingStrategy.executeWrite(program, "Set Variables", () -> {
                int typesSetLocal = 0;
                int namesSetLocal = 0;
                int failedLocal = 0;
                List<String> warningsLocal = new ArrayList<>();
                List<String> errorsLocal = new ArrayList<>();


                // Stage every storage change before removing anything. Exceptions during
                // application escape executeWrite so the transaction rolls back in full.
                List<StackVariablePlan> stackPlans = new ArrayList<>();
                try {
                    for (Map.Entry<String, Map<String, String>> entry : variables.entrySet()) {
                        if (entry.getKey().startsWith("Stack[")) {
                            stackPlans.add(planStackVariable(program, func, entry.getKey(), entry.getValue(), stackPlans, warningsLocal));
                        } else if (entry.getValue().containsKey("create") || entry.getValue().containsKey("replace")) {
                            throw new InvalidInputException("create/replace require a Stack[offset] storage key");
                        }
                    }
                } catch (InvalidInputException e) {
                    return new SetVariablesOutcome(0, 0, 1, warningsLocal, List.of(e.getMessage()));
                }
                Map<String, Map<String, String>> named = new LinkedHashMap<>(variables);
                named.keySet().removeIf(key -> key.startsWith("Stack["));
                Variable[] originalVariables = named.isEmpty() ? new Variable[0] : func.getAllVariables();
                for (StackVariablePlan plan : stackPlans) {
                    for (Variable overlap : plan.overlaps()) func.removeVariable(overlap);
                    if (plan.create()) {
                        Variable created = func.getStackFrame().createVariable(plan.name(), plan.offset(), plan.type(), SourceType.USER_DEFINED);
                        if (created == null) throw new InvalidInputException("Could not create local " + plan.name());
                    } else {
                        if (plan.typeRequested()) plan.target().setDataType(plan.type(), SourceType.USER_DEFINED);
                        if (plan.nameRequested()) plan.target().setName(plan.name(), SourceType.USER_DEFINED);
                    }
                    if (plan.typeRequested()) typesSetLocal++;
                    if (plan.nameRequested()) namesSetLocal++;
                }
                // Resolve names against ONE original recovered view. Re-decompiling
                // between typing and naming can invalidate the caller's SSA names.
                if (!named.isEmpty()) {
                    Map<String, HighSymbol> highTargets = new LinkedHashMap<>();
                    Map<String, Variable> lowTargets = new LinkedHashMap<>();
                    Map<String, DataType> types = new LinkedHashMap<>();
                    Map<String, String> names = new LinkedHashMap<>();
                    HighFunction original = null;
                    boolean originalRequested = false;
                    for (var entry : named.entrySet()) {
                        String oldName = entry.getKey();
                        var spec = entry.getValue();
                        String desired = spec.get("name");
                        names.put(oldName, desired == null || desired.isEmpty() ? oldName : desired);
                        for (Variable local : originalVariables) {
                            if (local.getName().equals(oldName)) { lowTargets.put(oldName, local); break; }
                        }
                        if (!lowTargets.containsKey(oldName)) {
                            // Decompile only when a name has no existing DB variable.
                            // Entirely storage-backed batches need no decompilation at all.
                            if (!originalRequested) {
                                original = freshVariableView(func, program);
                                originalRequested = true;
                            }
                            HighSymbol symbol = original == null ? null : findSymbolByName(original, oldName);
                            if (symbol != null) highTargets.put(oldName, symbol);
                            else throw new Refusal("Variable not found in original view: " + oldName);
                        }
                        String requested = spec.get("type");
                        if (requested != null) {
                            // Refuse only undefined -> undefined, the no-op this guard exists
                            // for. A defined variable may still be given an undefinedN type
                            // (int -> undefined4) or an undefined pointer (undefined *).
                            Variable lowTarget = lowTargets.get(oldName);
                            DataType currentType = lowTarget != null
                                    ? lowTarget.getDataType()
                                    : highTargets.get(oldName).getDataType();
                            String oldType = currentType == null ? null : currentType.getName();
                            if (NamingConventions.isUndefinedToUndefined(oldType, requested)) {
                                throw new Refusal("Rejected: " + oldName + " type " + oldType
                                        + " -> " + requested + " (still undefined)");
                            }
                            DataType type = ServiceUtils.resolveDataType(program.getDataTypeManager(), requested);
                            if (type == null) throw new Refusal("Unknown type '" + requested + "' for " + oldName);
                            type = type.clone(program.getDataTypeManager());
                            String error = validateVariableTypeRequest(requested, type);
                            if (error != null) throw new Refusal(error);
                            types.put(oldName, type);
                        }
                    }
                    for (String oldName : named.keySet()) {
                        String newName = names.get(oldName);
                        DataType type = types.get(oldName);
                        boolean rename = !newName.equals(oldName);
                        if (type == null && !rename) continue;
                        HighSymbol symbol = highTargets.get(oldName);
                        DataType actualType;
                        if (symbol != null) {
                            actualType = type != null ? type : symbol.getDataType();
                            HighFunctionDBUtil.updateDBVariable(symbol, rename ? newName : null,
                                type, SourceType.USER_DEFINED);
                        } else {
                            Variable target = lowTargets.get(oldName);
                            if (type != null) target.setDataType(type, SourceType.USER_DEFINED);
                            if (rename) target.setName(newName, SourceType.USER_DEFINED);
                            actualType = target.getDataType();
                        }
                        if (type != null) typesSetLocal++;
                        if (rename) {
                            namesSetLocal++;
                            String warning = NamingConventions.validateHungarianPrefix(newName, actualType.getName());
                            if (warning != null) warningsLocal.add(warning);
                        }
                    }
                    for (String oldName : named.keySet()) {
                        String newName = names.get(oldName);
                        DataType type = types.get(oldName);
                        if (type == null && newName.equals(oldName)) continue;
                        if (highTargets.containsKey(oldName)) {
                            String error = verifyPersistedVariableUpdate(
                                highTargets.get(oldName), newName, type);
                            if (error != null) throw new Refusal(error);
                        } else {
                            Variable target = lowTargets.get(oldName);
                            if (!newName.equals(target.getName())
                                    || (type != null && !variableTypesMatch(type, target.getDataType()))) {
                                throw new Refusal("Storage variable did not read back as requested: " + newName);
                            }
                        }
                    }
                }
                return new SetVariablesOutcome(typesSetLocal, namesSetLocal, failedLocal, warningsLocal, errorsLocal);
            });
        } catch (Exception e) {
            return Response.err(ServiceUtils.failureMessage(e) + (ambient
                ? " The surrounding transaction owns any partial changes; they were not rolled back here."
                : " Variable batch rolled back."));
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", outcome.failed() == 0 && outcome.errors().isEmpty());
        result.put("types_set", outcome.typesSet());
        result.put("names_set", outcome.namesSet());
        result.put("failed", outcome.failed());
        if (!outcome.warnings().isEmpty()) result.put("warnings", outcome.warnings());
        if (!outcome.errors().isEmpty()) result.put("errors", outcome.errors());
        return Response.ok(result);
    }

    /**
     * Individual variable renaming using HighFunctionDBUtil (fallback method).
     * This method uses decompilation but is more reliable for persistence.
     */
    public Response batchRenameVariablesIndividual(Function func, Map<String, String> variableRenames, Program program) {
        int variablesRenamed = 0;
        int variablesFailed = 0;
        final List<String> errors = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        final String functionName = func.getName();

        // Process each variable individually using the reliable method
        for (Map.Entry<String, String> entry : variableRenames.entrySet()) {
            String oldName = entry.getKey();
            String newName = entry.getValue();

            try {
                Response renameResult = renameVariableInFunction(functionName, null, oldName, newName, program);
                // Inspect the Response, do NOT string-compare its serialized form.
                // renameVariableInFunction returns Response.success("Variable
                // renamed"), whose toJson() is {"status":"success","message":
                // "Variable renamed"} -- it has never equalled the bare string
                // this used to test for, so every successful rename was counted
                // as a failure and its success payload filed as an error. The
                // comparison was written against the pre-Response raw-text
                // contract and was not updated when that contract changed.
                if (isVariableRenameSuccess(renameResult)) {
                    variablesRenamed++;
                    collectRenameWarnings(renameResult, oldName, warnings);
                } else {
                    variablesFailed++;
                    errors.add("Failed to rename '" + oldName + "' to '" + newName + "': "
                        + renameResult.toJson());
                }
            } catch (Exception e) {
                variablesFailed++;
                errors.add("Exception renaming '" + oldName + "' to '" + newName + "': " + e.getMessage());
            }
        }

        Map<String, Object> resultMap = new LinkedHashMap<>();
        // "success" must reflect what actually happened. Hardcoding true meant a
        // run in which every rename failed still reported success.
        resultMap.put("success", variablesFailed == 0);
        resultMap.put("method", "individual");
        resultMap.put("variables_renamed", variablesRenamed);
        resultMap.put("variables_failed", variablesFailed);
        if (!warnings.isEmpty()) {
            resultMap.put("warnings", warnings);
        }
        if (!errors.isEmpty()) {
            resultMap.put("errors", errors);
        }
        return Response.ok(resultMap);
    }

    /**
     * True if a {@link #renameVariableInFunction} response reports a completed
     * rename. {@code warnings} is present only when non-empty.
     *
     * @param response the response returned by renameVariableInFunction
     * @return whether the rename succeeded
     */
    public static boolean isVariableRenameSuccess(Response response) {
        if (!(response instanceof Response.Ok ok)) return false;
        if (!(ok.data() instanceof Map<?, ?> data)) return false;
        return "success".equals(String.valueOf(data.get("status")));
    }

    /**
     * Copy any warnings from a single successful rename into the batch's warning
     * list, prefixed with the variable they belong to. Without this the Hungarian
     * -notation warnings the individual path produces are dropped on the floor.
     *
     * @param response the response returned by renameVariableInFunction
     * @param oldName  the variable the response refers to
     * @param sink     list that collects the prefixed warnings
     */
    public static void collectRenameWarnings(Response response, String oldName, List<String> sink) {
        if (!(response instanceof Response.Ok ok)) return;
        if (!(ok.data() instanceof Map<?, ?> data)) return;
        if (!(data.get("warnings") instanceof List<?> found)) return;
        for (Object w : found) {
            if (w != null) sink.add(oldName + ": " + w);
        }
    }

    

    // ========================================================================
    // Function tag methods
    //
    // Thin wrappers over Ghidra's FunctionTagManager / Function.addTag / removeTag.
    // Tags are program-wide definitions (name + optional comment) that can be
    // attached to any Function. Adding a tag by name to a Function auto-creates
    // the tag definition if it does not already exist.
    // ========================================================================

    private static Map<String, Object> serializeTag(FunctionTag tag, Integer useCount) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", tag.getId());
        m.put("name", tag.getName());
        String comment = tag.getComment();
        m.put("comment", comment != null ? comment : "");
        if (useCount != null) m.put("use_count", useCount);
        return m;
    }

    @McpTool(path = "/add_function_tag", method = "POST",
             description = "Attach tags to ONE function (function + tags) OR MANY in one transaction (assignments=[{function,tags}, ...]). Tags are comma-separated and created on the fly (give a new tag a description with tag_comments). Replaces batch_add_function_tags and create_function_tag.",
             category = "function", access = ToolAccess.WRITE)
    public Response addFunctionTag(
            @Param(value = "function", source = ParamSource.BODY, paramType = Param.FUNCTION_REF, defaultValue = "",
                   description = "Function address or name (single mode). Omit when using assignments[].") Function func,
            @Param(value = "tags", source = ParamSource.BODY, defaultValue = "",
                   description = "Comma-separated tag names to attach (single mode).") String tagsCsv,
            @Param(value = "tag_comments", source = ParamSource.BODY, defaultValue = "{}",
                   description = "Optional object mapping a tag name to its description. Used only for a "
                               + "tag this call creates; a tag that already exists keeps its description "
                               + "(change one with set_function_tag_comment).") Map<String, String> tagComments,
            @Param(value = "assignments", source = ParamSource.BODY, defaultValue = "[]",
                   description = "Bulk mode: array of {function, tags} objects. When non-empty, function/tags are ignored.") List<Map<String, String>> assignments,
            @Param(value = "program", defaultValue = "") Program program) {
        if (assignments != null && !assignments.isEmpty()) {
            return batchAddFunctionTags(assignments, tagComments, program);
        }
        if (func == null) return Response.err("function is required (or pass assignments[] for bulk)");
        List<String> tagNames = ServiceUtils.csvTokens(tagsCsv);
        if (tagNames.isEmpty()) return Response.err("tags is required (comma-separated list)");

List<String> added = new ArrayList<>();
        List<String> alreadyPresent = new ArrayList<>();
        List<String> created = new ArrayList<>();
        try {
            threadingStrategy.executeWrite(program, "Add function tags via HTTP", () -> {
                attachTags(func, tagNames, tagComments, added, alreadyPresent, created);
                return null;
            });
            program.flushEvents();
        } catch (Exception e) {
            Msg.error(this, "Failed to add function tag(s)", e);
            return ServiceUtils.fail("add tag(s)", e);
        }

        return Response.ok(JsonHelper.mapOf(
                "status", "success",
                "function", func.getName(),
                "address", func.getEntryPoint().toString(),
                "added", added,
                "already_present", alreadyPresent,
                "created", created));
    }

    /**
     * Attach tags to a function, creating any tag that does not exist yet with the given
     * description. Runs inside the caller's write transaction. Ghidra's own {@code addTag}
     * would create the definition too, but with an empty description.
     */
    private static void attachTags(Function func, List<String> names, Map<String, String> descriptions,
            List<String> added, List<String> alreadyPresent, List<String> created) {
        FunctionTagManager mgr = func.getProgram().getFunctionManager().getFunctionTagManager();
        for (String name : names) {
            if (mgr.getFunctionTag(name) == null) {
                String description = descriptions == null ? null : descriptions.get(name);
                mgr.createFunctionTag(name, description == null ? "" : description);
                created.add(name);
            }
            // addTag reports success for a tag the function already has, so ask first.
            if (func.getTags().stream().anyMatch(t -> t.getName().equals(name))) {
                alreadyPresent.add(name);
            } else {
                func.addTag(name);
                added.add(name);
            }
        }
    }

    @McpTool(path = "/remove_function_tag", method = "POST",
             description = "Detach tags from ONE function (function + tags) OR MANY in one transaction (assignments=[{function,tags}, ...]). Does not delete the program-wide tag definition — use delete_function_tag for that. Replaces batch_remove_function_tags.",
             category = "function", access = ToolAccess.DESTRUCTIVE)
    public Response removeFunctionTag(
            @Param(value = "function", source = ParamSource.BODY, paramType = Param.FUNCTION_REF, defaultValue = "",
                   description = "Function address or name (single mode). Omit when using assignments[].") Function func,
            @Param(value = "tags", source = ParamSource.BODY, defaultValue = "",
                   description = "Comma-separated tag names to detach (single mode).") String tagsCsv,
            @Param(value = "assignments", source = ParamSource.BODY, defaultValue = "[]",
                   description = "Bulk mode: array of {function, tags} objects. When non-empty, function/tags are ignored.") List<Map<String, String>> assignments,
            @Param(value = "program", defaultValue = "") Program program) {
        if (assignments != null && !assignments.isEmpty()) {
            return batchRemoveFunctionTags(assignments, program);
        }
        if (func == null) return Response.err("function is required (or pass assignments[] for bulk)");
        List<String> tagNames = ServiceUtils.csvTokens(tagsCsv);
        if (tagNames.isEmpty()) return Response.err("tags is required (comma-separated list)");

Set<String> currentBefore = new HashSet<>();
        for (FunctionTag t : func.getTags()) currentBefore.add(t.getName());

        List<String> removed = new ArrayList<>();
        List<String> notPresent = new ArrayList<>();
        try {
            threadingStrategy.executeWrite(program, "Remove function tags via HTTP", () -> {
                for (String name : tagNames) {
                    if (currentBefore.contains(name)) {
                        func.removeTag(name);
                        removed.add(name);
                    } else {
                        notPresent.add(name);
                    }
                }
                return null;
            });
            program.flushEvents();
        } catch (Exception e) {
            Msg.error(this, "Failed to remove function tag(s)", e);
            return ServiceUtils.fail("remove tag(s)", e);
        }

        return Response.ok(JsonHelper.mapOf(
                "status", "success",
                "function", func.getName(),
                "address", func.getEntryPoint().toString(),
                "removed", removed,
                "not_present", notPresent));
    }

    @McpTool(path = "/list_function_tags",
             description = "List all program-wide function tag definitions with their use counts.",
             category = "function", access = ToolAccess.READ_ONLY)
    public Response listFunctionTags(
            @Param(value = "offset", defaultValue = "0",
                   description = "Number of tag definitions to skip before this page starts; 0 begins at "
                               + "the first. Negative values are clamped to 0.") int offset,
            @Param(value = "limit", defaultValue = "500",
                   description = "Maximum number of tags to return (default 500, which covers most programs in full). "
                               + "0 or less: no limit.") int limit,
            @Param(value = "program", defaultValue = "") Program program) {
        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        List<? extends FunctionTag> all = mgr.getAllFunctionTags();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (FunctionTag tag : all) {
            rows.add(serializeTag(tag, mgr.getUseCount(tag)));
        }
        rows.sort(Comparator.comparing(m -> ((String) m.get("name"))));
        return ServiceUtils.paged("tags", rows, offset, limit);
    }

    @McpTool(path = "/delete_function_tag", method = "POST",
             description = "Delete a program-wide function tag definition. This detaches the tag from every function that had it.",
             category = "function", access = ToolAccess.DESTRUCTIVE)
    public Response deleteFunctionTag(
            @Param(value = "name", source = ParamSource.BODY,
                   description = "Tag name to delete program-wide") String name,
            @Param(value = "program", defaultValue = "") Program program) {
        if (name == null || name.isEmpty()) return Response.err("name is required");

        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        FunctionTag tag = mgr.getFunctionTag(name);
        if (tag == null) return Response.err("Tag not found: " + name);

        final int useCount = mgr.getUseCount(tag);
        try {
            threadingStrategy.executeWrite(program, "Delete function tag via HTTP", () -> {
                tag.delete();
                return null;
            });
            program.flushEvents();
        } catch (Exception e) {
            Msg.error(this, "Failed to delete function tag", e);
            return ServiceUtils.fail("delete tag", e);
        }
        return Response.ok(JsonHelper.mapOf(
                "status", "success",
                "name", name,
                "detached_from_functions", useCount));
    }

    @McpTool(path = "/set_function_tag_comment", method = "POST",
             description = "Update the comment/description on an existing program-wide function tag.",
             category = "function", access = ToolAccess.WRITE)
    public Response setFunctionTagComment(
            @Param(value = "name", source = ParamSource.BODY,
                   description = "Tag name") String name,
            @Param(value = "comment", source = ParamSource.BODY,
                   description = "New comment text (pass an empty string to clear)") String comment,
            @Param(value = "program", defaultValue = "") Program program) {
        if (name == null || name.isEmpty()) return Response.err("name is required");

        FunctionTagManager mgr = program.getFunctionManager().getFunctionTagManager();
        FunctionTag tag = mgr.getFunctionTag(name);
        if (tag == null) return Response.err("Tag not found: " + name);

        final String newComment = comment != null ? comment : "";
        try {
            threadingStrategy.executeWrite(program, "Update function tag comment via HTTP", () -> {
                tag.setComment(newComment);
                return null;
            });
            program.flushEvents();
        } catch (Exception e) {
            Msg.error(this, "Failed to update tag comment", e);
            return ServiceUtils.fail("update comment", e);
        }
        return Response.ok(JsonHelper.mapOf(
                "status", "success",
                "tag", serializeTag(tag, mgr.getUseCount(tag))));
    }

    // Bulk helper for add_function_tag(assignments=[...]). Merged into add_function_tag in
    // 7.0.0; no longer a standalone @McpTool.
    public Response batchAddFunctionTags(
            @Param(value = "assignments", source = ParamSource.BODY,
                   description = "Array of {function, tags} objects. `function` may be an address or name; `tags` is a comma-separated list.") List<Map<String, String>> assignments,
            Map<String, String> tagComments,
            @Param(value = "program", defaultValue = "") Program program) {
        if (assignments == null || assignments.isEmpty()) return Response.err("assignments is required (non-empty array)");

        record TagAddCounts(int tagsAdded, int funcsTouched, List<Map<String, Object>> results) {}
        try {
            TagAddCounts counts = threadingStrategy.executeWrite(program, "Batch add function tags via HTTP", () -> {
                List<Map<String, Object>> results = new ArrayList<>();
                int tagsAdded = 0;
                int funcsTouched = 0;
                for (Map<String, String> entry : assignments) {
                    String ref = entry.get("function");
                    String tagsCsv = entry.get("tags");
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("function", ref);
                    if (ref == null || ref.isEmpty()) {
                        row.put("status", "error");
                        row.put("error", "missing function field");
                        results.add(row);
                        continue;
                    }
                    ServiceUtils.FunctionOrError lookup = ServiceUtils.getFunctionOrError(program, ref);
                    if (lookup.hasError()) {
                        row.put("status", "error");
                        row.put("error", lookup.message());
                        results.add(row);
                        continue;
                    }
                    Function func = lookup.function();
                    List<String> names = ServiceUtils.csvTokens(tagsCsv);
                    if (names.isEmpty()) {
                        row.put("status", "error");
                        row.put("error", "missing/empty tags field");
                        results.add(row);
                        continue;
                    }
                    List<String> added = new ArrayList<>();
                    List<String> already = new ArrayList<>();
                    List<String> made = new ArrayList<>();
                    attachTags(func, names, tagComments, added, already, made);
                    tagsAdded += added.size();
                    if (!added.isEmpty()) funcsTouched++;
                    row.put("status", "success");
                    row.put("address", func.getEntryPoint().toString());
                    row.put("added", added);
                    row.put("already_present", already);
                    row.put("created", made);
                    results.add(row);
                }
                return new TagAddCounts(tagsAdded, funcsTouched, results);
            });
            program.flushEvents();
            return Response.ok(JsonHelper.mapOf(
                    "status", "success",
                    "functions_touched", counts.funcsTouched(),
                    "tags_added", counts.tagsAdded(),
                    "results", counts.results()));
        } catch (Exception e) {
            Msg.error(this, "Batch add function tags failed", e);
            return ServiceUtils.fail("Batch", e);
        }
    }

    // Bulk helper for remove_function_tag(assignments=[...]). Merged into remove_function_tag
    // in 7.0.0; no longer a standalone @McpTool.
    public Response batchRemoveFunctionTags(
            @Param(value = "assignments", source = ParamSource.BODY,
                   description = "Array of {function, tags} objects.") List<Map<String, String>> assignments,
            @Param(value = "program", defaultValue = "") Program program) {
        if (assignments == null || assignments.isEmpty()) return Response.err("assignments is required (non-empty array)");

        record TagRemoveCounts(int tagsRemoved, int funcsTouched, List<Map<String, Object>> results) {}
        try {
            TagRemoveCounts counts = threadingStrategy.executeWrite(program, "Batch remove function tags via HTTP", () -> {
                List<Map<String, Object>> results = new ArrayList<>();
                int tagsRemoved = 0;
                int funcsTouched = 0;
                for (Map<String, String> entry : assignments) {
                    String ref = entry.get("function");
                    String tagsCsv = entry.get("tags");
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("function", ref);
                    if (ref == null || ref.isEmpty()) {
                        row.put("status", "error");
                        row.put("error", "missing function field");
                        results.add(row);
                        continue;
                    }
                    ServiceUtils.FunctionOrError lookup = ServiceUtils.getFunctionOrError(program, ref);
                    if (lookup.hasError()) {
                        row.put("status", "error");
                        row.put("error", lookup.message());
                        results.add(row);
                        continue;
                    }
                    Function func = lookup.function();
                    List<String> names = ServiceUtils.csvTokens(tagsCsv);
                    if (names.isEmpty()) {
                        row.put("status", "error");
                        row.put("error", "missing/empty tags field");
                        results.add(row);
                        continue;
                    }
                    Set<String> have = new HashSet<>();
                    for (FunctionTag t : func.getTags()) have.add(t.getName());
                    List<String> removed = new ArrayList<>();
                    List<String> notPresent = new ArrayList<>();
                    for (String n : names) {
                        if (have.contains(n)) {
                            func.removeTag(n);
                            removed.add(n);
                        } else {
                            notPresent.add(n);
                        }
                    }
                    tagsRemoved += removed.size();
                    if (!removed.isEmpty()) funcsTouched++;
                    row.put("status", "success");
                    row.put("address", func.getEntryPoint().toString());
                    row.put("removed", removed);
                    row.put("not_present", notPresent);
                    results.add(row);
                }
                return new TagRemoveCounts(tagsRemoved, funcsTouched, results);
            });
            program.flushEvents();
            return Response.ok(JsonHelper.mapOf(
                    "status", "success",
                    "functions_touched", counts.funcsTouched(),
                    "tags_removed", counts.tagsRemoved(),
                    "results", counts.results()));
        } catch (Exception e) {
            Msg.error(this, "Batch remove function tags failed", e);
            return ServiceUtils.fail("Batch", e);
        }
    }
}
