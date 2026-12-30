package com.xebyte.headless;

import com.xebyte.core.ProjectPaths;
import com.xebyte.core.ProjectVersionControl;
import com.xebyte.core.Refusal;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;

/** {@link CheckoutLeases.Ops} over the headless provider's open project. */
public final class HeadlessLeaseOps implements CheckoutLeases.Ops {

    private final HeadlessProgramProvider provider;
    private final ProjectVersionControl versionControl;

    public HeadlessLeaseOps(HeadlessProgramProvider provider, ProjectVersionControl versionControl) {
        this.provider = provider;
        this.versionControl = versionControl;
    }

    private DomainFile file(String path) {
        Project project = provider.getProject();
        if (project == null) {
            return null;
        }
        try {
            return ProjectPaths.file(project, path);
        } catch (Refusal gone) {
            return null;
        }
    }

    private Program openProgram(String path) {
        for (Program program : provider.getAllOpenPrograms()) {
            DomainFile file = program.getDomainFile();
            if (file != null && path.equals(file.getPathname())) {
                return program;
            }
        }
        return null;
    }

    @Override
    public long modificationStamp(String path) {
        Program program = openProgram(path);
        return program == null ? CheckoutLeases.NOT_OPEN : program.getModificationNumber();
    }

    @Override
    public boolean isCheckedOut(String path) {
        DomainFile file = file(path);
        return file != null && file.isCheckedOut();
    }

    @Override
    public boolean modifiedOnDisk(String path) {
        DomainFile file = file(path);
        return file != null && file.modifiedSinceCheckout();
    }

    @Override
    public boolean holdsWork(String path) {
        Program program = openProgram(path);
        return (program != null && program.isChanged()) || modifiedOnDisk(path);
    }

    @Override
    public boolean checkin(String path, String comment) {
        versionControl.checkin(path, comment, false, false);
        return !isCheckedOut(path);
    }

    /**
     * The threading strategy's lock does not stop a script, which writes in transactions of its
     * own. The program's lock does: it is refused while a transaction is open, which for a
     * script is its whole run, and no new one starts while it is held. So the check happens
     * under it. Ghidra will not close a locked program, so the close comes just after, and the
     * program is looked at once more: a transaction open by then, or an edit committed since the
     * check, stops the release with the program still open. Once it is closed, Ghidra itself
     * refuses to undo the checkout of a file that something has opened again.
     */
    @Override
    public boolean release(String path, long untouchedStamp) {
        Program program = openProgram(path);
        if (program != null) {
            if (!program.lock("release checkout")) {
                return false;
            }
            boolean upgradedOnOpen;
            long checkedStamp;
            try {
                upgradedOnOpen = program.isChanged();
                checkedStamp = program.getModificationNumber();
                boolean untouched = checkedStamp == untouchedStamp;
                if ((upgradedOnOpen && !untouched) || modifiedOnDisk(path)) {
                    return false;
                }
            } finally {
                program.unlock();
            }
            boolean writtenSince = program.getCurrentTransactionInfo() != null
                || program.getModificationNumber() != checkedStamp
                || program.isChanged() != upgradedOnOpen;
            if (writtenSince) {
                return false;
            }
            provider.releaseCachedProgram(path, false);
        }
        if (modifiedOnDisk(path)) {
            return false;
        }
        versionControl.undoCheckout(path, false);
        return !isCheckedOut(path);
    }

    @Override
    public void closeCopy(String path) {
        provider.releaseCachedProgram(path, false);
    }
}
