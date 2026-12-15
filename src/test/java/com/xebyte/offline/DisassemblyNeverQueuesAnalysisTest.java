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

    private static final Pattern CONSTRUCTION =
        Pattern.compile("(\\w+)\\s*=\\s*new\\s+DisassembleCommand\\s*\\(");

    @Test
    public void everyDisassembleCommandDisablesCodeAnalysis() throws IOException {
        List<String> offenders = new ArrayList<>();
        int sites = 0;
        try (Stream<Path> files = Files.walk(ProjectSource.mainSourceRoot())) {
            for (Path file : (Iterable<Path>) files.filter(p -> p.toString().endsWith(".java"))::iterator) {
                String source = ProjectSource.read(file);
                if (source.contains("new DisassembleCommand") && !CONSTRUCTION.matcher(source).find()) {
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
        assertTrue("found no DisassembleCommand construction at all; the pattern is stale", sites > 0);
        assertTrue("DisassembleCommand without enableCodeAnalysis(false):\n  "
            + String.join("\n  ", offenders), offenders.isEmpty());
    }
}
