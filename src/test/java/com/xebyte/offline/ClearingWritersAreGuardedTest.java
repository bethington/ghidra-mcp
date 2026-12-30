package com.xebyte.offline;

import org.junit.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Every method that calls {@code Listing.clearCodeUnits} checks first for named globals the
 * clear would destroy (CODING_STANDARDS.md 3.1).
 *
 * <p>Clearing removes whole code units, so a write can delete a neighbour it never named. The
 * guard was added one writer at a time, and {@code merge_program_documentation} was missed:
 * it cleared a named, typed global out of existence and reported success.
 *
 * <p>This reads source text, so it catches a new writer before anything calls it. It proves
 * the guard is called ahead of the clear, not that its answer is obeyed; the
 * {@code *GhidraTest} classes for each writer prove that.
 */
public class ClearingWritersAreGuardedTest {

    /** Each of these answers "what would this write destroy?". */
    private static final Pattern GUARD =
        Pattern.compile("\\b(?:evictionRejection|dataMergeWouldDestroy)\\s*\\(");

    /** {@code File#method} to the reason it may clear without the guard. */
    private static final Map<String, String> EXEMPT = Map.of(
        "FunctionService.java#redisassembleStaleNoReturnCalls",
            "Clears exactly one existing instruction and disassembles it again in place, so its "
                + "range never reaches a data unit.");

    private static final Pattern CLEAR = Pattern.compile("\\.clearCodeUnits\\s*\\(");
    private static final Pattern METHOD = Pattern.compile(
        "(?m)^    (?! )(?:(?:public|protected|private|static|final|synchronized)\\s+)*"
            + "[\\w.<>\\[\\], ?]+\\s(\\w+)\\s*\\(");
    private static final Pattern COMMENT = Pattern.compile("(?s)/\\*.*?\\*/|//[^\n]*");

    private record Writer(String key, boolean guarded) {}

    /** Every clearing call in one file, keyed by the method that makes it. */
    private static List<Writer> writersIn(String fileName, String source) {
        String code = COMMENT.matcher(source).replaceAll(" ");
        List<Writer> writers = new ArrayList<>();
        Matcher clear = CLEAR.matcher(code);
        while (clear.find()) {
            String name = "<unknown>";
            int start = 0;
            Matcher method = METHOD.matcher(code).region(0, clear.start());
            while (method.find()) {
                name = method.group(1);
                start = method.start();
            }
            writers.add(new Writer(fileName + "#" + name,
                GUARD.matcher(code.substring(start, clear.start())).find()));
        }
        return writers;
    }

    private static List<Writer> allWriters() throws IOException {
        List<Writer> writers = new ArrayList<>();
        try (Stream<Path> files = Files.walk(ProjectSource.mainSourceRoot())) {
            for (Path p : files.filter(f -> f.toString().endsWith(".java")).sorted().toList()) {
                writers.addAll(writersIn(p.getFileName().toString(), ProjectSource.read(p)));
            }
        }
        return writers;
    }

    @Test
    public void everyClearingWriterChecksForNamedGlobals() throws IOException {
        List<Writer> writers = allWriters();
        // Fewer than today's six means the pattern stopped seeing one, not that it left.
        assertTrue("found only " + writers.size() + " clearCodeUnits calls; the pattern is stale",
            writers.size() >= 6);

        List<String> offenders = writers.stream()
            .filter(w -> !w.guarded() && !EXEMPT.containsKey(w.key())).map(Writer::key).toList();
        assertEquals("clears code units without asking what that destroys. Call "
            + "DataTypeService.evictionRejection first and return its refusal, or add the method "
            + "to EXEMPT with the reason it cannot reach a named global", List.of(), offenders);
    }

    @Test
    public void everyExemptionIsStillNeeded() throws IOException {
        Set<String> stale = new TreeSet<>(EXEMPT.keySet());
        allWriters().stream().filter(w -> !w.guarded()).map(Writer::key).forEach(stale::remove);
        assertEquals("no longer clears unguarded; delete the entry", Set.of(), stale);
    }

    @Test
    public void aGuardInACommentOrAnotherMethodDoesNotCount() {
        String source = """
            class Probe {
                Response guarded(Program program) {
                    Response r = evictionRejection(program);
                    if (r != null) return r;
                    listing.clearCodeUnits(a, b, false);
                }

                Response unguarded(Program program) {
                    // evictionRejection(program) is somebody else's job
                    listing.clearCodeUnits(a, b, false);
                }
            }
            """;
        assertEquals(List.of(new Writer("Probe.java#guarded", true),
            new Writer("Probe.java#unguarded", false)), writersIn("Probe.java", source));
    }
}
