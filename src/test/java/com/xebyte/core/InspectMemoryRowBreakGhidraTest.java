package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * inspect_memory_content breaks its dump into rows of 16 bytes. The row break was the two
 * characters backslash and n, a leftover from when the response was a hand-built JSON string,
 * so a client saw "4F \n4E" in the hex and could not tell a row break from the bytes 5C 6E.
 */
public class InspectMemoryRowBreakGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private AnalysisService service;

    @BeforeClass public static void initialize() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests", installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)), configuration);
        }
    }

    @Before public void setUp() throws Exception {
        builder = GhidraTestPrograms.builder("inspect-memory", ProgramBuilder._X86, "windows");
        program = builder.getProgram();
        builder.createMemory(".data", "0x1000", 256);
        // "Usage: %s [OPTIO" then "N]\n" (5C 6E: a real backslash and n in the data) and a NUL.
        builder.setBytes("0x1000", "55 73 61 67 65 3a 20 25 73 20 5b 4f 50 54 49 4f 4e 5d 5c 6e 00");
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        provider.trackOpenProgram(program);
        DirectThreadingStrategy threading = new DirectThreadingStrategy();
        service = new AnalysisService(provider, threading, new FunctionService(provider, threading));
    }

    @After public void tearDown() { builder.dispose(); }

    @SuppressWarnings("unchecked")
    @Test public void rowsAreSeparatedByARealNewline() {
        Response response = service.inspectMemoryContent(program.getAddressFactory().getAddress("0x1000"), 21, true, program);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) response).data();

        assertEquals("55 73 61 67 65 3A 20 25 73 20 5B 4F 50 54 49 4F \n4E 5D 5C 6E 00", data.get("hex_dump"));
        // The backslash and n on the second row are the data; the break before them is the row.
        assertEquals("Usage: %s [OPTIO\nN]\\n\\0", data.get("ascii_repr"));
    }
}
