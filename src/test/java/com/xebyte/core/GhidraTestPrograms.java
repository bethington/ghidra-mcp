package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

/**
 * The one way the real-Ghidra tests build a program.
 *
 * <p>{@link ProgramBuilder#dispose()} releases the program only if the builder is its consumer.
 * Every test here used to pass itself as the consumer ({@code new ProgramBuilder(..., this)}),
 * so {@code dispose()} released nothing and no program ever closed. Each one then stayed in
 * Ghidra's static {@code AutoAnalysisManager} map with its analyzers' byte-pattern tables, about
 * 5 MB a program: 120 of them made the suite outgrow Gradle's default 512 MB test heap.
 *
 * <p>These builders own their program, so {@code dispose()} closes it.
 * {@code GhidraTestProgramsGhidraTest} pins that, and {@code TestProgramsAreBuiltHereTest}
 * keeps every test going through this class.
 */
final class GhidraTestPrograms {

    private static boolean builtInTypesDiscovered;

    private GhidraTestPrograms() {}

    /**
     * Built-in data types are only discovered by {@code ClassSearcher}, which a plain
     * {@code ApplicationConfiguration} does not run. A program built before that has run freezes
     * the shared built-in type manager without them (a later search fails with "Transaction not
     * permitted: read-only"), and the decompiler's decoded types then alias the wrong built-ins:
     * an {@code int} came back as {@code bool}, depending on the class-search order. Running it
     * here, before the first program exists, makes that independent of which test class runs first.
     */
    private static synchronized void discoverBuiltInTypes() throws Exception {
        if (!builtInTypesDiscovered) {
            ClassSearcher.search(TaskMonitor.DUMMY);
            builtInTypesDiscovered = true;
        }
    }

    /** A program in the language's default compiler spec. */
    static ProgramBuilder builder(String name, String languageId) throws Exception {
        discoverBuiltInTypes();
        return new ProgramBuilder(name, languageId, null, null);
    }

    /** A program in the named compiler spec ({@code "gcc"}, {@code "windows"}). */
    static ProgramBuilder builder(String name, String languageId, String compilerSpecId)
            throws Exception {
        discoverBuiltInTypes();
        return new ProgramBuilder(name, languageId, compilerSpecId, null);
    }
}
