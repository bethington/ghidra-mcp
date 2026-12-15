package com.xebyte.offline;

import junit.framework.TestCase;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Real-Ghidra tests build programs through {@code com.xebyte.core.GhidraTestPrograms}.
 *
 * <p>A builder made with the test as its consumer is never closed by {@code dispose()}, and every
 * such program stays in Ghidra's static analysis-manager map for the rest of the run. 120 of
 * them made the suite outgrow Gradle's default test heap.
 */
public class TestProgramsAreBuiltHereTest extends TestCase {

    private static final Pattern DIRECT = Pattern.compile("new\\s+(Toy)?ProgramBuilder\\s*\\(");
    private static final Set<String> ALLOWED = Set.of(
        "GhidraTestPrograms.java",            // the helper itself
        "GhidraTestProgramsGhidraTest.java"); // pins the Ghidra behaviour it works around

    public void testEveryProgramBuilderComesFromTheHelper() throws Exception {
        Path root = ProjectSource.path("src", "test", "java");
        List<String> offenders;
        try (Stream<Path> files = Files.walk(root)) {
            offenders = files
                .filter(p -> p.toString().endsWith(".java"))
                .filter(p -> !ALLOWED.contains(p.getFileName().toString()))
                .filter(p -> DIRECT.matcher(stripComments(read(p))).find())
                .map(p -> root.relativize(p).toString())
                .sorted()
                .toList();
        }
        assertEquals("Build test programs with GhidraTestPrograms.builder(...), so that dispose() "
            + "closes them", List.of(), offenders);
    }

    private static String read(Path p) {
        try {
            return ProjectSource.read(p);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static String stripComments(String source) {
        return source.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\n]*", "");
    }
}
