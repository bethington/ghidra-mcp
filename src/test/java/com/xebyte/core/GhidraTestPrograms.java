package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;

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

    private GhidraTestPrograms() {}

    /** A program in the language's default compiler spec. */
    static ProgramBuilder builder(String name, String languageId) throws Exception {
        return new ProgramBuilder(name, languageId, null, null);
    }

    /** A program in the named compiler spec ({@code "gcc"}, {@code "windows"}). */
    static ProgramBuilder builder(String name, String languageId, String compilerSpecId)
            throws Exception {
        return new ProgramBuilder(name, languageId, compilerSpecId, null);
    }
}
