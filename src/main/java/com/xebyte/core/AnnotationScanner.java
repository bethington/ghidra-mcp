package com.xebyte.core;

import java.lang.annotation.Annotation;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.logging.Level;
import java.util.logging.Logger;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Discovers {@link McpTool}-annotated methods on service instances via reflection
 * and generates {@link EndpointDef} records for HTTP registration plus JSON schemas
 * for dynamic MCP tool discovery.
 *
 * <h3>Usage</h3>
 * <pre>{@code
 * AnnotationScanner scanner = new AnnotationScanner(
 *     listingService, functionService, commentService, ...);
 *
 * // Register discovered endpoints
 * for (EndpointDef ep : scanner.getEndpoints()) {
 *     server.createContext(ep.path(), ...);
 * }
 *
 * // Generate JSON schema for /mcp/schema
 * String schema = scanner.generateSchema();
 * }</pre>
 *
 * @since 4.3.0
 */
public class AnnotationScanner {

    private static final Logger LOG = Logger.getLogger(AnnotationScanner.class.getName());
    private static final String NO_DEFAULT = Param.NO_DEFAULT;

    /**
     * Fallback used only by the constructors that predate {@link ThreadingStrategy}
     * support (kept so existing callers and offline test fixtures compile
     * unchanged). Runs directly on the calling thread with no locking --
     * adequate for single-threaded offline scanning, never used by the real
     * plugin or headless server, both of which always pass their own strategy
     * through the three-argument constructor below.
     */
    private static final ThreadingStrategy DIRECT_NO_LOCK = new ThreadingStrategy() {
        @Override
        public <T> T executeRead(Callable<T> action) throws Exception {
            return action.call();
        }

        @Override
        public <T> T executeWrite(Program program, String txName, Callable<T> action) throws Exception {
            if (program == null) {
                throw new IllegalArgumentException("Program cannot be null for write operations");
            }
            int tx = program.startTransaction(txName);
            boolean success = false;
            try {
                T result = action.call();
                success = true;
                return result;
            } finally {
                program.endTransaction(tx, success);
            }
        }
    };

    private final List<EndpointDef> endpoints = new ArrayList<>();
    private final List<ToolDescriptor> descriptors = new ArrayList<>();
    private final ProgramProvider programProvider;
    private final ThreadingStrategy threadingStrategy;

    /**
     * Scan the given service instances for {@link McpTool}-annotated methods.
     *
     * @param services service objects to scan (e.g., ListingService, FunctionService, ...)
     */
    public AnnotationScanner(Object... services) {
        this(null, DIRECT_NO_LOCK, services);
    }

    /**
     * Scan the given service instances for {@link McpTool}-annotated methods.
     *
     * @param programProvider provider for resolving programs (enables dry-run support)
     * @param services        service objects to scan
     */
    public AnnotationScanner(ProgramProvider programProvider, Object... services) {
        this(programProvider, DIRECT_NO_LOCK, services);
    }

    /**
     * Scan the given service instances for {@link McpTool}-annotated methods.
     *
     * @param programProvider  provider for resolving programs (enables dry-run support)
     * @param threadingStrategy strategy the dry-run wrapper uses to run the wrapped
     *                          write under the same locking rules as a real write
     *                          ({@code executeWrite}); pass the same instance the
     *                          scanned services themselves were built with
     * @param services          service objects to scan
     */
    public AnnotationScanner(ProgramProvider programProvider, ThreadingStrategy threadingStrategy,
            Object... services) {
        this.programProvider = programProvider;
        this.threadingStrategy = threadingStrategy != null ? threadingStrategy : DIRECT_NO_LOCK;
        for (Object service : services) {
            scanService(service);
        }
        // Sort by path for deterministic ordering
        endpoints.sort(Comparator.comparing(EndpointDef::path));
        descriptors.sort(Comparator.comparing(ToolDescriptor::path));
    }

    /** The provider every scanned endpoint resolves programs through; null for a bare scanner. */
    public ProgramProvider getProgramProvider() {
        return programProvider;
    }

    /** Returns all discovered endpoints. */
    public List<EndpointDef> getEndpoints() {
        return Collections.unmodifiableList(endpoints);
    }

    /** Returns all tool descriptors (for schema generation). */
    public List<ToolDescriptor> getDescriptors() {
        return Collections.unmodifiableList(descriptors);
    }

    /**
     * Add a descriptor to the schema output for a route that is registered
     * directly (e.g. {@code server.createContext(...)}/{@code safeContext(...)})
     * rather than discovered via {@code @McpTool} reflection. Unlike
     * {@link #scanService(Object)}, this does NOT add a dispatch entry to
     * {@link #getEndpoints()} — the caller already owns routing for the path.
     * Used by {@link ManualToolDescriptors} so hand-registered utility/server/
     * project routes appear in {@code /mcp/schema} (and therefore the bridge's
     * dynamic tool discovery) instead of being live-but-invisible.
     */
    public void addManualDescriptor(ToolDescriptor descriptor) {
        // A path is advertised once. Adding the same manual list twice listed every
        // hand-coded route twice in /mcp/schema. Where a route is both annotated and
        // hand-described -- the catalog regenerator scans both servers' services in one
        // bag, and /open_project is annotated headless but hand-coded with two extra
        // GUI parameters -- the annotated descriptor stays and gains whatever
        // parameters only the other one declares, so neither server's are lost.
        for (int i = 0; i < descriptors.size(); i++) {
            ToolDescriptor existing = descriptors.get(i);
            if (!existing.path().equals(descriptor.path())) {
                continue;
            }
            List<ParamDescriptor> merged = new ArrayList<>(existing.params());
            Set<String> names = new HashSet<>();
            for (ParamDescriptor p : merged) names.add(p.name());
            for (ParamDescriptor p : descriptor.params()) {
                if (names.add(p.name())) merged.add(p);
            }
            descriptors.set(i, new ToolDescriptor(existing.path(), existing.method(),
                existing.description(), existing.category(), existing.categoryDescription(),
                existing.access(), existing.internal(), merged));
            return;
        }
        descriptors.add(descriptor);
        descriptors.sort(Comparator.comparing(ToolDescriptor::path));
    }

    /**
     * Generate a JSON schema string describing agent-visible tools.
     * Internal endpoints stay registered as HTTP routes but are omitted here
     * so the bridge never advertises them as MCP tools.
     */
    public String generateSchema() {
        List<ToolDescriptor> visible = new ArrayList<>();
        for (ToolDescriptor d : descriptors) {
            if (!d.internal()) {
                visible.add(d);
            }
        }
        List<Map<String, Object>> tools = new ArrayList<>();
        for (ToolDescriptor d : visible) {
            tools.add(d.toMap());
        }
        return JsonHelper.toJson(JsonHelper.mapOf(
            "tools", tools,
            "count", visible.size()
        ));
    }

    // ==================================================================
    // Scanning
    // ==================================================================

    private void scanService(Object service) {
        // Read @McpToolGroup for class-level category and description
        McpToolGroup groupAnn = service.getClass().getAnnotation(McpToolGroup.class);
        String groupCategory = groupAnn != null ? groupAnn.value()
            : service.getClass().getSimpleName().toLowerCase().replaceAll("service$", "");
        String groupDescription = groupAnn != null ? groupAnn.description() : "";

        for (Method method : service.getClass().getDeclaredMethods()) {
            McpTool tool = method.getAnnotation(McpTool.class);
            if (tool == null) continue;

            try {
                method.setAccessible(true);
                ParamBinding[] bindings = buildBindings(method);
                EndpointDef.EndpointHandler handler = createHandler(service, method, tool, bindings);
                endpoints.add(new EndpointDef(tool.path(), tool.method(), handler));
                // Use @McpTool.category if set, otherwise fall back to @McpToolGroup or class name
                String category = (tool.category() != null && !tool.category().isEmpty())
                    ? tool.category() : groupCategory;
                descriptors.add(buildDescriptor(tool, method, bindings, category, groupDescription));
                LOG.fine("Registered annotated endpoint: " + tool.method() + " " + tool.path());
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Failed to register " + tool.path() + ": " + e.getMessage(), e);
            }
        }
    }

    private ParamBinding[] buildBindings(Method method) {
        Parameter[] params = method.getParameters();
        Annotation[][] paramAnnotations = method.getParameterAnnotations();
        ParamBinding[] bindings = new ParamBinding[params.length];

        for (int i = 0; i < params.length; i++) {
            Param param = findParamAnnotation(paramAnnotations[i]);
            if (param != null) {
                bindings[i] = new ParamBinding(param, params[i].getType());
            }
        }
        return bindings;
    }

    private static Param findParamAnnotation(Annotation[] annotations) {
        for (Annotation ann : annotations) {
            if (ann instanceof Param p) return p;
        }
        return null;
    }

    // ==================================================================
    // Handler creation
    // ==================================================================

    private EndpointDef.EndpointHandler createHandler(Object service, Method method,
            McpTool tool, ParamBinding[] bindings) {
        boolean isWrite = "POST".equalsIgnoreCase(tool.method());
        Set<String> known = knownParams(tool, bindings, isWrite);
        return (query, body) -> {
            // First, because an unknown name may be a misspelled `program`.
            Response unknown = unknownParamRejection(tool.path(), known, query, body);
            if (unknown != null) {
                return unknown;
            }
            // Pooled HTTP threads: clear on entry so a prior request that somehow
            // skipped its finally cannot stamp this response with a stale program.
            ServiceUtils.clearResolvedProgramName();
            try {
                Object[] args = new Object[bindings.length];
                IllegalArgumentException bindFailure = null;
                for (int i = 0; i < bindings.length; i++) {
                    if (bindings[i] == null) {
                        continue;
                    }
                    // A malformed value is reported after the program and entities resolve,
                    // so a missing program is still the first thing a caller hears about.
                    try {
                        args[i] = resolveParam(bindings[i], query, body);
                    } catch (IllegalArgumentException e) {
                        if (bindFailure == null) {
                            bindFailure = e;
                        }
                    }
                }
                Function resolvedFunction = EntityParams.resolve(bindings, args, programProvider);
                if (bindFailure != null) {
                    throw bindFailure;
                }

                // Dry-run support: wrap POST endpoints in a transaction that always rolls back.
                // Must check BOTH the query string and the JSON body -- this project's own
                // convention (CLAUDE.md "Code Conventions") is that most POST params live in
                // the body, and a caller following that convention for dry_run too got a SILENT
                // real write here: the query-only check below was always false, so this whole
                // rollback branch never ran and every dry_run body param fell through to
                // method.invoke(...) unguarded. Confirmed live 2026-08-09 on /batch_set_comments
                // (see reference_dry_run_silently_writes.md).
                if (isWrite && isDryRunRequested(query, body) && !tool.dryRun()
                        && !declaresParam(bindings, "dry_run")) {
                    return Response.err("dry_run is not supported by " + tool.path() + ": its effect "
                        + "is not a change to the program database (it saves, closes, checks in, or "
                        + "works on files, the server or another service), so a rollback could not undo "
                        + "it. Nothing was done.");
                }
                // A tool with its own dry_run previews by itself. Wrapping it as well would hold a
                // transaction open on the current program, which may not even be the one it writes.
                if (isWrite && isDryRunRequested(query, body) && programProvider != null
                        && !declaresParam(bindings, "dry_run")) {
                    Program program = resolveProgramForDryRun(bindings, query, body);
                    if (program != null) {
                        // Ghidra nests by counting entries on ONE transaction, so an inner
                        // rollback aborts the whole thing — with an ambient transaction open,
                        // "undo just my part" is not something this can honour, and trying
                        // would silently discard the outer owner's work. Refuse instead:
                        // a clear error beats destroying an in-progress edit or script run.
                        if (program.getCurrentTransactionInfo() != null) {
                            return Response.err("dry_run cannot run while another transaction is "
                                + "open on " + program.getName() + " (a GUI edit or a script). Its "
                                + "rollback would abort that transaction too. Retry once the "
                                + "in-progress operation finishes.");
                        }
                        // Opened inside executeWrite so the dry run holds the write lock
                        // like the write it previews; the wrapped method's own
                        // executeWrite re-enters that lock on this thread and nests its
                        // transaction in this one, which the rollback then discards.
                        return threadingStrategy.executeWrite(program, "[DRY RUN] " + tool.path(), () -> {
                            int tx = program.startTransaction("[DRY RUN] " + tool.path());
                            try {
                                // Inject before dry-run wrap so the program label survives
                                // the Text conversion; wrapDryRun prefixes into the same object.
                                Response result = stampResolvedFunction(injectResolvedProgram(
                                        (Response) method.invoke(service, args)), resolvedFunction);
                                return wrapDryRunResponse(result);
                            } finally {
                                program.endTransaction(tx, false); // Always rollback
                            }
                        });
                    }
                }

                Response result = stampResolvedFunction(
                        injectResolvedProgram((Response) method.invoke(service, args)), resolvedFunction);
                return isWrite && tool.dryRun() ? warnIfUnsaveable(result) : result;
            } catch (Refusal refusal) {
                // A parameter that names nothing (no such program, no function there).
                return Response.err(refusal.getMessage());
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof Refusal refusal) {
                    return Response.err(refusal.getMessage());
                }
                Throwable fault = cause != null ? cause : e;
                String msg = ServiceUtils.failureMessage(fault);
                LOG.log(Level.WARNING, "Error in " + tool.path() + ": " + msg, fault);
                return Response.err("Error in " + tool.path() + ": " + msg);
            } catch (Exception e) {
                String msg = ServiceUtils.failureMessage(e);
                LOG.log(Level.WARNING, "Invocation error for " + tool.path() + ": " + msg, e);
                return Response.err("Error invoking " + tool.path() + ": " + msg);
            } finally {
                ServiceUtils.clearResolvedProgramName();
            }
        };
    }

    /**
     * Append a warning to a successful program edit that can never be saved. The edit
     * applied, so the response is right to say success; what it does not say is that the
     * edit lives only in memory, because the program is an in-memory copy of a versioned
     * file that is not checked out ({@link ProgramSaves#unsaveableReason}). Without this, every edit reported success
     * and the loss surfaced only at close.
     */
    static Response warnIfUnsaveable(Response response) {
        Program program = ServiceUtils.peekResolvedProgram();
        if (program == null || !(response instanceof Response.Ok ok)
                || !(ok.data() instanceof Map<?, ?> map) || !program.isChanged()) {
            return response;
        }
        String reason = ProgramSaves.unsaveableReason(program);
        if (reason == null) {
            return response;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            out.put(String.valueOf(e.getKey()), e.getValue());
        }
        List<Object> warnings = new ArrayList<>();
        Object existing = out.get("warnings");
        if (existing instanceof Collection<?> c) {
            warnings.addAll(c);
        } else if (existing != null) {
            warnings.add(existing);
        }
        warnings.add(reason);
        out.put("warnings", warnings);
        return Response.ok(out);
    }

    /**
     * Name the function a call acted on: {@code resolved_function: {name, address}}. A function
     * parameter accepts a name or any address inside the function, so the caller may not know
     * which one it got until the response says.
     */
    static Response stampResolvedFunction(Response response, Function function) {
        if (function == null || !(response instanceof Response.Ok ok) || !(ok.data() instanceof Map<?, ?> map)
                || map.containsKey("resolved_function")) {
            return response;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            out.put(String.valueOf(e.getKey()), e.getValue());
        }
        out.put("resolved_function", JsonHelper.mapOf("name", function.getName(),
            "address", AddressKeys.of(function)));
        return Response.ok(out);
    }

    /**
     * Stamp {@code "program": "<resolved>"} on object payloads that do not already
     * name their subject. Skip Text/array/scalar and never overwrite
     * {@code program}/{@code program_name} — get_metadata and get_function_count
     * already speak for themselves.
     */
    static Response injectResolvedProgram(Response response) {
        String name = ServiceUtils.peekResolvedProgramName();
        if (name == null || name.isEmpty() || response == null) {
            return response;
        }
        if (!(response instanceof Response.Ok ok)) {
            return response;
        }
        Object data = ok.data();
        if (data instanceof Map<?, ?> map) {
            if (map.containsKey("program") || map.containsKey("program_name")) {
                return response;
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("program", name);
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.put(String.valueOf(e.getKey()), e.getValue());
            }
            return Response.ok(out);
        }
        if (data == null
                || data instanceof CharSequence
                || data instanceof Number
                || data instanceof Boolean
                || data instanceof Collection
                || data.getClass().isArray()) {
            return response;
        }
        // Non-Map objects that still serialize as JSON objects (rare).
        String json = response.toJson();
        if (json == null || !json.startsWith("{")) {
            return response;
        }
        Map<String, Object> parsed = JsonHelper.parseJson(json);
        if (parsed.containsKey("program") || parsed.containsKey("program_name")) {
            return response;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("program", name);
        out.putAll(parsed);
        return Response.ok(out);
    }

    /** Every spelling a call to this tool may use, canonical names first in declared order. */
    private static Set<String> knownParams(McpTool tool, ParamBinding[] bindings, boolean isWrite) {
        Set<String> known = new LinkedHashSet<>();
        List<String> aliases = new ArrayList<>();
        for (ParamBinding binding : bindings) {
            if (binding == null) continue;
            known.add(binding.param.value());
            if (binding.aliases != null) aliases.addAll(List.of(binding.aliases));
        }
        known.addAll(aliases);
        if (isWrite) known.add("dry_run");
        // /open_project documents two GUI-only parameters that the headless server ignores.
        known.addAll(ManualToolDescriptors.documentedParams(tool.path()));
        return known;
    }

    /**
     * A refusal naming the parameters this tool does not have, or null when it has them all.
     * An unknown one used to be dropped and the call reported success, so a misspelled
     * argument looked as if it had worked (#721).
     */
    private static Response unknownParamRejection(String path, Set<String> known,
            Map<String, String> query, Map<String, Object> body) {
        Set<String> unknown = new TreeSet<>();
        if (query != null) unknown.addAll(query.keySet());
        if (body != null) unknown.addAll(body.keySet());
        unknown.removeAll(known);
        unknown.remove("");
        if (unknown.isEmpty()) return null;
        return Response.err("Unknown parameter(s) for " + path + ": " + String.join(", ", unknown)
            + ". Nothing was done. " + (known.isEmpty() ? "It takes no parameters."
                : "Valid parameters: " + String.join(", ", known)));
    }

    /** A tool that takes {@code dry_run} itself implements its own preview. */
    private static boolean declaresParam(ParamBinding[] bindings, String name) {
        for (ParamBinding b : bindings) {
            if (b != null && b.param != null && name.equals(b.param.value())) {
                return true;
            }
        }
        return false;
    }

    /**
     * True if the caller asked for a dry run, whether "dry_run" arrived as a query
     * param (?dry_run=true, what the Python bridge's registry.py synthesizes) or as
     * a JSON body field (what a direct-HTTP caller sends when it follows this
     * project's own "POST params go in the body" convention).
     */
    private static boolean isDryRunRequested(Map<String, String> query, Map<String, Object> body) {
        if ("true".equalsIgnoreCase(query.get("dry_run"))) return true;
        Object raw = body != null ? body.get("dry_run") : null;
        if (raw instanceof Boolean b) return b;
        if (raw instanceof String s) return "true".equalsIgnoreCase(s);
        return false;
    }

    /**
     * Resolve the Program for dry-run wrapping by finding the "program" param binding.
     */
    private Program resolveProgramForDryRun(ParamBinding[] bindings, Map<String, String> query,
            Map<String, Object> body) {
        // Look for a @Param(value = "program") binding
        for (ParamBinding binding : bindings) {
            if (binding != null && "program".equals(binding.param.value())) {
                // Query first, then body -- a POST caller following this project's
                // "POST params go in the body" convention puts it there, and reading
                // only the query made a dry run preview the wrong program.
                String programName = query.get("program");
                if (programName == null || programName.isEmpty()) {
                    Object raw = body != null ? body.get("program") : null;
                    if (raw != null) programName = String.valueOf(raw);
                }
                if (programName != null && !programName.isEmpty()) {
                    return programProvider.getProgram(programName);
                }
                break;
            }
        }
        // Fall back to current program
        return programProvider.getCurrentProgram();
    }

    /**
     * Wrap a response to indicate it was a dry-run (no changes were committed).
     */
    private static Response wrapDryRunResponse(Response response) {
        Object data = response.asEmbeddable();
        if (data instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dry_run", true);
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.put(String.valueOf(e.getKey()), e.getValue());
            }
            return Response.ok(out);
        }
        return Response.ok(JsonHelper.mapOf("dry_run", true, "result", data));
    }

    // ==================================================================
    // Parameter resolution
    // ==================================================================

    /**
     * Resolve a parameter from its declared source, falling back to the other one
     * when the declared source does not carry it at all.
     *
     * {@link Param#source()} defaults to {@link ParamSource#QUERY}. On a POST tool
     * that declares its other parameters as BODY, any parameter left at the default
     * -- {@code program} on 192 declarations across 103 POST tools -- is therefore
     * looked for in the query string and silently missed when the caller puts it in
     * the JSON body alongside everything else. For {@code program} the consequence
     * is not a missing argument but a WRONG TARGET: resolution falls through to the
     * current program, so a bookmark, comment or rename addressed to one program
     * lands in whichever program happens to be active, and the response says
     * success. That is how 16442 bookmarks describing one DLL were written into
     * a different DLL without a single error.
     *
     * This generalises what {@code isDryRunRequested} already does by hand for
     * {@code dry_run}, and for the same reason it gives: the Python bridge
     * synthesizes query params while a direct-HTTP caller follows this project's
     * own "POST params go in the body" convention. Both are legitimate; a parameter
     * should be found wherever the caller put it.
     *
     * The declared source still wins when it has a value, so nothing that works
     * today changes meaning.
     */
    static Object resolveParam(ParamBinding binding, Map<String, String> query,
            Map<String, Object> body) {
        boolean declaredQuery = binding.param.source() == ParamSource.QUERY;
        boolean inDeclared = declaredQuery ? presentIn(binding, query) : presentIn(binding, body);
        if (!inDeclared) {
            boolean inOther = declaredQuery ? presentIn(binding, body) : presentIn(binding, query);
            if (inOther) {
                return declaredQuery ? resolveBodyParam(binding, body)
                                     : resolveQueryParam(binding, query);
            }
        }
        return declaredQuery ? resolveQueryParam(binding, query)
                             : resolveBodyParam(binding, body);
    }

    /** Whether a map actually carries this parameter, under its name or any alias. */
    static boolean presentIn(ParamBinding binding, Map<String, ?> values) {
        if (values == null || values.isEmpty()) return false;
        if (values.containsKey(binding.param.value())) return true;
        if (binding.aliases != null) {
            for (String alias : binding.aliases) {
                if (values.containsKey(alias)) return true;
            }
        }
        return false;
    }

    private static Object resolveQueryParam(ParamBinding binding, Map<String, String> query) {
        // Try canonical name first, then aliases
        String value = query.get(binding.param.value());
        if (value == null && binding.aliases != null) {
            for (String alias : binding.aliases) {
                value = query.get(alias);
                if (value != null) break;
            }
        }
        Class<?> type = binding.javaType;
        String def = binding.param.defaultValue();
        boolean hasDef = !NO_DEFAULT.equals(def);

        if (type == String.class) {
            if (value != null) return value;
            return hasDef ? (def.isEmpty() ? null : def) : null;

        } else if (type == int.class) {
            int defaultVal = hasDef ? parseIntSafe(def, 0) : 0;
            return exactInt(value, defaultVal, hasDef, binding.param.value());

        } else if (type == Integer.class) {
            if (value == null || value.isEmpty()) {
                if (hasDef) {
                    try { return Integer.valueOf(def); }
                    catch (NumberFormatException e) { return null; }
                }
                return null;
            }
            try { return Integer.parseInt(value); } catch (NumberFormatException e) { return null; }

        } else if (type == boolean.class) {
            boolean defaultVal = hasDef && Boolean.parseBoolean(def);
            if (value == null || value.isEmpty()) return defaultVal;
            return "true".equalsIgnoreCase(value);

        } else if (type == Boolean.class) {
            if (value == null || value.isEmpty()) {
                // An EMPTY defaultValue means "no default" for a nullable tri-state
                // filter, exactly as the String/Integer branches above treat it.
                // Boolean.valueOf("") is false, so returning it here would turn an
                // OMITTED filter into an active "== false" filter.
                return (hasDef && !def.isEmpty()) ? Boolean.valueOf(def) : null;
            }
            return Boolean.parseBoolean(value);

        } else if (type == double.class) {
            double defaultVal = hasDef ? parseDoubleSafe(def, 0.0) : 0.0;
            if (value == null || value.isEmpty()) return defaultVal;
            return parseDoubleSafe(value, defaultVal);

        } else if (type == long.class) {
            long defaultVal = hasDef ? parseLongSafe(def, 0L) : 0L;
            if (value == null || value.isEmpty()) return defaultVal;
            return parseLongSafe(value, defaultVal);
        } else if (type == List.class) {
            return requireMapList(value);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Object resolveBodyParam(ParamBinding binding, Map<String, Object> body) {
        // Try canonical name first, then aliases
        Object raw = body.get(binding.param.value());
        if (raw == null && binding.aliases != null) {
            for (String alias : binding.aliases) {
                raw = body.get(alias);
                if (raw != null) break;
            }
        }
        Class<?> type = binding.javaType;
        String def = binding.param.defaultValue();
        boolean hasDef = !NO_DEFAULT.equals(def);

        // Special: fieldsJson conversion (serialize complex objects to JSON string)
        if (binding.param.fieldsJson()) {
            return raw == null && hasDef ? def : convertFieldsJson(raw);
        }

        if (type == String.class) {
            if (raw != null) return String.valueOf(raw);
            return hasDef ? (def.isEmpty() ? null : def) : null;

        } else if (type == int.class) {
            int defaultVal = hasDef ? parseIntSafe(def, 0) : 0;
            return exactInt(raw, defaultVal, hasDef, binding.param.value());

        } else if (type == Integer.class) {
            if (raw == null) {
                if (hasDef) {
                    try { return Integer.valueOf(def); }
                    catch (NumberFormatException e) { return null; }
                }
                return null;
            }
            return JsonHelper.getInt(raw, 0);

        } else if (type == long.class) {
            long defaultVal = hasDef ? parseLongSafe(def, 0L) : 0L;
            if (raw == null) return defaultVal;
            if (raw instanceof Number n) return n.longValue();
            try { return Long.parseLong(String.valueOf(raw)); }
            catch (NumberFormatException e) { return defaultVal; }

        } else if (type == boolean.class) {
            boolean defaultVal = hasDef && Boolean.parseBoolean(def);
            if (raw == null) return defaultVal;
            if (raw instanceof Boolean b) return b;
            return "true".equalsIgnoreCase(String.valueOf(raw));

        } else if (type == Boolean.class) {
            if (raw == null) {
                // See the note in the query-string coercion above: an empty
                // defaultValue means "unset", not "false".
                return (hasDef && !def.isEmpty()) ? Boolean.valueOf(def) : null;
            }
            if (raw instanceof Boolean b) return b;
            return Boolean.parseBoolean(String.valueOf(raw));

        } else if (type == double.class) {
            double defaultVal = hasDef ? parseDoubleSafe(def, 0.0) : 0.0;
            if (raw == null) return defaultVal;
            if (raw instanceof Number n) return n.doubleValue();
            return parseDoubleSafe(String.valueOf(raw), defaultVal);

        } else if (type == Map.class) {
            return convertStringMap(body, binding.param.value());

        } else if (type == List.class) {
            return requireMapList(raw);

        } else if (type == Object.class) {
            return raw;
        }
        return raw;
    }

    // ==================================================================
    // Type conversion helpers
    // ==================================================================

    private static int exactInt(Object value, int defaultValue, boolean hasDefault, String name) {
        // An empty query value ("?limit=") means "not given", as it always did.
        boolean absent = value == null || value instanceof String text && text.isEmpty();
        if (absent && hasDefault) return defaultValue;
        try {
            if (value instanceof Number || value instanceof String) {
                return new java.math.BigDecimal(value.toString()).intValueExact();
            }
        } catch (NumberFormatException | ArithmeticException ignored) {
        }
        throw new IllegalArgumentException(name + " must be a signed 32-bit integer");
    }

    private static List<Map<String, String>> requireMapList(Object value) {
        if (value == null) return null;
        if (value instanceof String text) {
            com.google.gson.JsonElement parsed = com.google.gson.JsonParser.parseString(text);
            if (!parsed.isJsonArray()) throw new IllegalArgumentException("Expected an array of objects");
            int index = 0;
            for (com.google.gson.JsonElement item : parsed.getAsJsonArray()) {
                if (!item.isJsonObject()) throw new IllegalArgumentException("Item " + index + " must be an object");
                index++;
            }
            return JsonHelper.toMapStringList(parsed);
        }
        if (!(value instanceof List<?> items)) throw new IllegalArgumentException("Expected an array of objects");
        for (int index = 0; index < items.size(); index++) {
            if (!(items.get(index) instanceof Map<?, ?>))
                throw new IllegalArgumentException("Item " + index + " must be an object");
        }
        return ServiceUtils.convertToMapList(value);
    }

    private static String convertFieldsJson(Object obj) {
        if (obj == null) return null;
        if (obj instanceof String s) return s;
        if (obj instanceof List<?> || obj instanceof Map<?, ?>) return JsonHelper.toJson(obj);
        return obj.toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> convertStringMap(Map<String, Object> body, String key) {
        Object obj = body.get(key);
        if (obj instanceof Map) return (Map<String, String>) obj;
        if (obj instanceof String s) {
            Map<String, String> result = new HashMap<>();
            Map<String, Object> parsed = JsonHelper.parseJson(s);
            parsed.forEach((k, v) -> result.put(k, v != null ? String.valueOf(v) : null));
            return result;
        }
        return new HashMap<>();
    }

    private static int parseIntSafe(String s, int def) {
        try { return Integer.parseInt(s); } catch (NumberFormatException e) { return def; }
    }

    private static long parseLongSafe(String s, long def) {
        try { return Long.parseLong(s); } catch (NumberFormatException e) { return def; }
    }

    private static double parseDoubleSafe(String s, double def) {
        try { return Double.parseDouble(s); } catch (NumberFormatException e) { return def; }
    }

    // ==================================================================
    // Schema generation
    // ==================================================================

    /**
     * What every {@code program} parameter means unless its tool says otherwise; it
     * states what resolution accepts ({@link ServiceUtils#getProgramOrError}).
     */
    static final String PROGRAM_PARAM_DESCRIPTION = "Target program: its project path "
        + "(/folder/name) or a name unique in the project; it is opened on first use. Omit it "
        + "only when exactly one program is open.";

    private static String describe(Param param) {
        if (param.description().isEmpty() && "program".equals(param.value())) {
            return PROGRAM_PARAM_DESCRIPTION;
        }
        return param.description();
    }

    private ToolDescriptor buildDescriptor(McpTool tool, Method method, ParamBinding[] bindings,
            String category, String categoryDescription) {
        List<ParamDescriptor> params = new ArrayList<>();
        for (ParamBinding binding : bindings) {
            if (binding == null) continue;
            params.add(new ParamDescriptor(
                binding.param.value(),
                jsonType(binding.javaType, binding.param.fieldsJson()),
                binding.param.source().name().toLowerCase(),
                !NO_DEFAULT.equals(binding.param.defaultValue()),
                NO_DEFAULT.equals(binding.param.defaultValue()) ? null : binding.param.defaultValue(),
                describe(binding.param),
                binding.param.paramType(),
                binding.param.allowEmpty(),
                // Declared alternative spellings. resolveQueryParam / resolveBodyParam
                // already accept these; publishing them is what lets a schema-driven
                // client know that, instead of calling a valid spelling unknown.
                binding.aliases == null ? List.of() : List.of(binding.aliases)
            ));
        }
        return new ToolDescriptor(tool.path(), tool.method(), tool.description(),
            category, categoryDescription, tool.access(), tool.internal(), params);
    }

    private static String jsonType(Class<?> type, boolean fieldsJson) {
        if (type == String.class) return fieldsJson ? "json" : "string";
        if (type == int.class || type == Integer.class) return "integer";
        if (type == long.class || type == Long.class) return "integer";
        if (type == boolean.class || type == Boolean.class) return "boolean";
        if (type == double.class || type == Double.class) return "number";
        if (type == Map.class) return "object";
        if (type == List.class) return "array";
        if (type == Object.class) return "any";
        return "string";
    }

    // ==================================================================
    // Descriptor records
    // ==================================================================

    /** Describes an MCP tool for schema generation. */
    public record ToolDescriptor(String path, String method, String description,
            String category, String categoryDescription, ToolAccess access,
            boolean internal, List<ParamDescriptor> params) {

        /** Map form used by {@link #toJson()} and by {@link AnnotationScanner#generateSchema()}. */
        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("path", path);
            out.put("method", method);
            if (description != null && !description.isEmpty()) {
                out.put("description", description);
            }
            if (category != null && !category.isEmpty()) {
                out.put("category", category);
            }
            if (categoryDescription != null && !categoryDescription.isEmpty()) {
                out.put("category_description", categoryDescription);
            }
            // Emitted only when classified, so an unclassified tool carries no
            // hints and the client keeps its own defaults. The bridge turns
            // these into MCP's readOnlyHint / destructiveHint annotations.
            if (access != null && access != ToolAccess.UNSPECIFIED) {
                out.put("read_only", access.isReadOnly());
                out.put("destructive", access.isDestructive());
            }
            if (internal) {
                out.put("internal", true);
            }
            List<Map<String, Object>> paramMaps = new ArrayList<>();
            for (ParamDescriptor p : params) {
                paramMaps.add(p.toMap());
            }
            out.put("params", paramMaps);
            return out;
        }

        /** Serialize to JSON via Gson. */
        public String toJson() {
            return JsonHelper.toJson(toMap());
        }
    }

    /**
     * Describes a tool parameter for schema generation.
     *
     * <p>{@code aliases} are the alternative spellings the runtime resolver accepts
     * for this parameter (see {@link Param#aliases()}). They are part of the public
     * contract -- the server genuinely serves them -- so they belong in /mcp/schema.
     * Before 7.0.0 they were honoured at dispatch but never published, so the schema
     * understated what the server accepts and any schema-driven client or checker
     * treated a valid spelling as an unknown parameter.
     */
    public record ParamDescriptor(String name, String type, String source,
            boolean optional, String defaultValue, String description, String paramType,
            boolean allowEmpty, List<String> aliases) {

        /** Normalize {@code aliases} so no caller has to hand in a non-null list. */
        public ParamDescriptor {
            aliases = (aliases == null) ? List.of() : List.copyOf(aliases);
        }

        /** Back-compat overload for callers predating the {@code aliases} component. */
        public ParamDescriptor(String name, String type, String source, boolean optional,
                String defaultValue, String description, String paramType, boolean allowEmpty) {
            this(name, type, source, optional, defaultValue, description, paramType,
                 allowEmpty, List.of());
        }

        /** Map form used by {@link #toJson()} and by {@link ToolDescriptor#toMap()}. */
        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("name", name);
            out.put("type", type);
            out.put("source", source);
            out.put("required", !optional);
            if (defaultValue != null) {
                out.put("default", defaultValue);
            }
            if (description != null && !description.isEmpty()) {
                out.put("description", description);
            }
            if (paramType != null && !paramType.isEmpty()) {
                out.put("param_type", paramType);
            }
            // Only emitted when the parameter actually declares alternatives, so the
            // 200-odd tools that declare none keep schema output without an aliases key.
            if (aliases != null && !aliases.isEmpty()) {
                out.put("aliases", aliases);
            }
            // Only emitted when true: the bridge drops "" arguments unless a
            // parameter declares that empty carries meaning.
            if (allowEmpty) {
                out.put("allow_empty", true);
            }
            return out;
        }

        /** Serialize to JSON via Gson. */
        public String toJson() {
            return JsonHelper.toJson(toMap());
        }
    }

    // ==================================================================
    // Internal binding record
    // ==================================================================

    /** Package-private so AnnotationScannerParamSourceTest can build one directly. */
    record ParamBinding(Param param, Class<?> javaType, String[] aliases) {
        ParamBinding(Param param, Class<?> javaType) {
            this(param, javaType, effectiveAliases(param));
        }
    }

    /** The spellings a {@link Param#FUNCTION_REF} parameter accepts besides its own name. */
    private static final List<String> FUNCTION_REF_ALIASES =
        List.of("address", "name", "function_address", "function_name", "function");

    /**
     * The alias spellings of a parameter: those it declares, plus, for a function
     * reference, the standard set. Declared once here instead of on the 26 endpoints that
     * used to repeat the list, in two different orders.
     */
    static String[] effectiveAliases(Param param) {
        if (!Param.FUNCTION_REF.equals(param.paramType())) {
            return param.aliases();
        }
        Set<String> all = new LinkedHashSet<>(List.of(param.aliases()));
        all.addAll(FUNCTION_REF_ALIASES);
        all.remove(param.value());
        return all.toArray(new String[0]);
    }
}

