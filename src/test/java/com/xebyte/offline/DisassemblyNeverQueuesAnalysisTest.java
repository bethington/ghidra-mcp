package com.xebyte.offline;

import org.junit.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.Assert.assertTrue;

/**
 * Every {@code DisassembleCommand} the server builds must turn auto-analysis off (#685).
 *
 * <p>The command submits each new instruction to the program's AutoAnalysisManager unless
 * told not to, and for a contiguous range can start that analysis on the calling thread.
 * From an endpoint that means: work the caller did not ask for, running on an HTTP thread,
 * and (under dry_run) tasks that outlive the rollback and hold a transaction the next
 * dry run refuses to nest in. {@code disassemble_bytes} shipped like that under
 * a comment saying "Prevent auto-analysis cascade" while the other two sites already had
 * {@code enableCodeAnalysis(false)}.
 *
 * <p>This reads source text on purpose, like {@code DecompiledOutputIsStampedTest}: it
 * catches a new site before anything calls it. {@code DisassembleBytesNoAnalysisGhidraTest}
 * proves the behaviour for the endpoint that had the bug.
 */
public class DisassemblyNeverQueuesAnalysisTest {

    /** Short or fully qualified: create_function's site spelled out the package and slipped
     *  past the first version of this pattern. */
    private static final String NEW_COMMAND = "new\\s+(?:[\\w.]+\\.)?DisassembleCommand\\s*\\(";
    private static final Pattern ANY_CONSTRUCTION = Pattern.compile(NEW_COMMAND);
    private static final Pattern CONSTRUCTION = Pattern.compile("(\\w+)\\s*=\\s*" + NEW_COMMAND);

    @Test
    public void everyDisassembleCommandDisablesCodeAnalysis() throws IOException {
        List<String> offenders = new ArrayList<>();
        int sites = 0;
        try (Stream<Path> files = Files.walk(ProjectSource.mainSourceRoot())) {
            for (Path file : (Iterable<Path>) files.filter(p -> p.toString().endsWith(".java"))::iterator) {
                String source = ProjectSource.read(file);
                if (ANY_CONSTRUCTION.matcher(source).results().count()
                        > CONSTRUCTION.matcher(source).results().count()) {
                    offenders.add(file.getFileName() + ": DisassembleCommand built without a variable, "
                        + "so enableCodeAnalysis(false) cannot have been called on it");
                }
                Matcher m = CONSTRUCTION.matcher(source);
                while (m.find()) {
                    sites++;
                    String variable = m.group(1);
                    int applyAt = source.indexOf(variable + ".applyTo(", m.end());
                    String between = applyAt < 0 ? "" : source.substring(m.end(), applyAt);
                    if (applyAt < 0 || !between.contains(variable + ".enableCodeAnalysis(false)")) {
                        int line = source.substring(0, m.start()).split("\n", -1).length;
                        offenders.add(file.getFileName() + ":" + line + " `" + variable
                            + "` reaches applyTo without enableCodeAnalysis(false)");
                    }
                }
            }
        }
        // Four sites today: create_function, disassemble_bytes, clear_flow_and_repair and the
        // decompilation tree. Fewer found means the pattern stopped seeing one, not that it left.
        assertTrue("found only " + sites + " DisassembleCommand constructions; the pattern is stale",
            sites >= 4);
        assertTrue("DisassembleCommand without enableCodeAnalysis(false):\n  "
            + String.join("\n  ", offenders), offenders.isEmpty());
    }
}
