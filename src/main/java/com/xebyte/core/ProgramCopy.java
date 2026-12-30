package com.xebyte.core;

import db.DBHandle;
import ghidra.framework.data.OpenMode;
import ghidra.framework.store.db.PackedDatabase;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A private, throwaway copy of an open program, unsaved edits included.
 *
 * <p>For a preview that has to do the real work to know its result. Doing it on the open
 * program and rolling back is not private: Ghidra has one transaction per program, so an edit
 * the user makes meanwhile is rolled back too, and auto-analysis still hears about the changes.
 */
final class ProgramCopy implements AutoCloseable {
    private final Path dir;
    private PackedDatabase database;
    private Program program;

    /** Fails with an {@link java.io.IOException} while a transaction is open on {@code original}. */
    static ProgramCopy of(Program original) throws Exception {
        ProgramCopy copy = new ProgramCopy(Files.createTempDirectory("ghidra-mcp-preview"));
        try {
            File file = copy.dir.resolve("preview.gzf").toFile();
            original.saveToPackedFile(file, TaskMonitor.DUMMY);
            copy.database = PackedDatabase.getPackedDatabase(file, true, TaskMonitor.DUMMY);
            DBHandle handle = copy.database.open(TaskMonitor.DUMMY);
            try {
                copy.program = new ProgramDB(handle, OpenMode.UPDATE, TaskMonitor.DUMMY, copy);
            } finally {
                if (copy.program == null) handle.close();
            }
            return copy;
        } catch (Throwable t) {
            copy.close();
            throw t;
        }
    }

    private ProgramCopy(Path dir) { this.dir = dir; }

    Program program() { return program; }

    @Override public void close() {
        if (program != null) program.release(this);
        if (database != null) database.dispose();
        File[] files = dir.toFile().listFiles();
        if (files != null) for (File file : files) deleteOrWarn(file);
        deleteOrWarn(dir.toFile());
    }

    private static void deleteOrWarn(File file) {
        if (!file.delete() && file.exists()) {
            ghidra.util.Msg.warn(ProgramCopy.class, "Could not delete temporary file " + file);
        }
    }
}
