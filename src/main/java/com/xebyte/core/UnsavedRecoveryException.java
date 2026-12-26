package com.xebyte.core;

/**
 * A program was not opened because a Ghidra crash left unsaved edits in its recovery files,
 * and an ordinary open deletes them.
 *
 * <p>Ghidra's own window asks. A tool call cannot, so it refuses and names both ways to keep
 * the edits.
 */
public final class UnsavedRecoveryException extends RuntimeException {

    public UnsavedRecoveryException(String path) {
        super("Not opened: Ghidra closed unexpectedly while " + path + " had unsaved changes, and "
            + "opening it normally would delete the recovery files that hold them. Restore them "
            + "with open_program recover_unsaved=true (then save_program keeps them, and "
            + "close_program save=false discards them), or open the program in the Ghidra window "
            + "and answer its recovery prompt.");
    }
}
