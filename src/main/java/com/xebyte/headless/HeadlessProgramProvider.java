/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.xebyte.headless;

import com.xebyte.core.ProjectProgramProvider;
import ghidra.base.project.GhidraProject;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ProjectManager;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.store.LockException;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Headless mode implementation of ProgramProvider.
 *
 * Manages programs directly without relying on GUI services like ProgramManager.
 * Programs can be loaded from files or Ghidra project folders.
 */
public class HeadlessProgramProvider extends ProjectProgramProvider {

    private Project project;
    private GhidraProject ghidraProject;  // For headless project management
    private volatile CheckoutLeases leases;  // null: never check out or in automatically

    /**
     * Create a new HeadlessProgramProvider.
     */
    public HeadlessProgramProvider() {
        // okToUpgrade: headless may upgrade a program's stored format on open. The GUI
        // may not -- an upgrade needs an exclusive checkout it must not take silently.
        super(null, true);
    }

    @Override
    protected Project project() {
        return project;
    }

    /** Check out what is opened from now on, for {@code leases} to settle once it goes idle. */
    public void useLeases(CheckoutLeases leases) {
        this.leases = leases;
    }

    @Override
    public Program openDomainFile(DomainFile df, boolean recoverUnsaved) throws Exception {
        CheckoutLeases current = leases;
        if (current == null) {
            return super.openDomainFile(df, recoverUnsaved);
        }
        // Already open is not a new open: a checkout now would leave this copy behind it.
        if (isOpen(df.getPathname())) {
            return super.openDomainFile(df, recoverUnsaved);
        }
        DomainFile target = checkOutForLease(df);
        Program program = super.openDomainFile(target, recoverUnsaved);
        long now = System.currentTimeMillis();
        if (target.isCheckedOut()) {
            current.opened(target.getPathname(), program.getModificationNumber(), now);
        } else if (target.isVersioned()) {
            current.openedReadOnly(target.getPathname(), now);
        }
        return program;
    }

    private boolean isOpen(String path) {
        for (Program program : getAllOpenPrograms()) {
            DomainFile file = program.getDomainFile();
            if (file != null && path.equals(file.getPathname())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Take the exclusive checkout a write will need. When someone else holds it the program
     * still opens, read-only, because reading must not depend on who is editing.
     */
    private DomainFile checkOutForLease(DomainFile df) {
        if (!df.isVersioned() || df.isCheckedOut()) {
            return df;
        }
        try {
            if (!df.checkout(true, TaskMonitor.DUMMY)) {
                Msg.warn(this, df.getPathname() + " is checked out elsewhere; opening read-only");
                return df;
            }
            ProjectData data = df.getParent().getProjectData();
            data.refresh(true);
            DomainFile again = data.getFile(df.getPathname());
            return again != null ? again : df;
        } catch (Exception e) {
            Msg.warn(this, "Could not check out " + df.getPathname() + "; opening read-only: "
                + e.getMessage());
            return df;
        }
    }

    /** Hand every checkout already in the project to the leases, so a restart strands none. */
    private void adoptCheckouts(DomainFolder folder, CheckoutLeases current) throws IOException {
        for (DomainFile file : folder.getFiles()) {
            if (file.isCheckedOut()) {
                current.adopt(file.getPathname(), System.currentTimeMillis());
            }
        }
        for (DomainFolder sub : folder.getFolders()) {
            adoptCheckouts(sub, current);
        }
    }

    /**
     * Create a HeadlessProgramProvider with an existing Ghidra project.
     *
     * @param project The Ghidra project to use
     */
    public HeadlessProgramProvider(Project project) {
        this();
        this.project = project;
    }

    @Override
    public Program getCurrentProgram() {
        // Headless has no GUI focus. Exactly one open program is unambiguous;
        // zero or many leaves nothing honest to return — inventing sticky
        // "current" state is what made a 17-program survey return one binary's
        // numbers seventeen times (headless never reassigned after the first load,
        // and /switch_program is not even registered headless).
        Program[] open = getAllOpenPrograms();
        return (open != null && open.length == 1) ? open[0] : null;
    }

    @Override
    public void setCurrentProgram(Program program) {
        // Explicit no-op: headless has no current-program concept. GUI providers
        // implement this against ProgramManager / CodeBrowser focus; pretending
        // here would reintroduce sticky omit-program state with no way to steer it.
    }

    /**
     * Get the current project.
     *
     * <p>Also satisfies {@link ProgramProvider#getProject()}, which is how the
     * shared {@code @McpTool} project endpoints in {@code com.xebyte.core}
     * reach ProjectData without a PluginTool. Keep it public and keep the
     * signature — dropping it would silently make {@code /move_file},
     * {@code /move_folder} and friends GUI-only again.
     *
     * @return The current project, or null if none set
     */
    @Override
    public Project getProject() {
        return project;
    }

    /**
     * Result of {@link #openProject(String, GhidraServerManager)}. Structured so a
     * malformed {@code ghidra://} URL surfaces as an error instead of a boolean
     * false that looked like "file not found".
     */
    public static final class OpenProjectResult {
        public final boolean success;
        public final String error;
        public final String projectName;
        public final boolean shared;
        public final String repository;
        public final String localProjectDir;

        private OpenProjectResult(boolean success, String error, String projectName,
                                  boolean shared, String repository, String localProjectDir) {
            this.success = success;
            this.error = error;
            this.projectName = projectName;
            this.shared = shared;
            this.repository = repository;
            this.localProjectDir = localProjectDir;
        }

        public static OpenProjectResult ok(String projectName, boolean shared,
                                           String repository, String localProjectDir) {
            return new OpenProjectResult(true, null, projectName, shared, repository, localProjectDir);
        }

        public static OpenProjectResult fail(String error) {
            return new OpenProjectResult(false, error, null, false, null, null);
        }
    }

    /**
     * Open a local {@code .gpr} or a shared Ghidra Server repository URL.
     *
     * <p>When {@code projectPath} is a {@code ghidra://} URL, opens (or creates)
     * a persistent shared project bound to that repository. A plain filesystem
     * path keeps the pre-existing local {@code .gpr} behaviour exactly.
     *
     * @param projectPath {@code .gpr}/directory path, or {@code ghidra://host[:port]/repo}
     * @param serverManager required for URL opens (connected adapter + credentials)
     */
    public OpenProjectResult openProject(String projectPath, GhidraServerManager serverManager) {
        if (projectPath == null || projectPath.isBlank()) {
            return OpenProjectResult.fail("Project path required");
        }
        // Any ghidra: string must parse as a server URL or fail — never fall
        // through to the local .gpr branch (that would mkdir a project named
        // after the URL string).
        if (SharedProjectLocator.isGhidraUrl(projectPath)) {
            return openSharedProject(projectPath.trim(), serverManager);
        }
        return openLocalProject(projectPath.trim());
    }

    /**
     * Open a local Ghidra project (any form {@link #resolveLocalProject} accepts).
     *
     * @param projectPath Path to the .gpr file (e.g., "/projects/MyProject.gpr")
     * @return true if project was opened successfully
     */
    public boolean openProject(String projectPath) {
        return openProject(projectPath, null).success;
    }

    /**
     * Where a caller-supplied local project path points: the directory holding
     * {@code <name>.gpr} and {@code <name>.rep}, plus the name; or why it
     * points nowhere. Pure filesystem inspection, no Ghidra state, so the
     * decision table is testable without an installation.
     */
    public static final class LocalProjectRef {
        public final File parentDir;
        public final String name;
        public final String error;

        private LocalProjectRef(File parentDir, String name, String error) {
            this.parentDir = parentDir;
            this.name = name;
            this.error = error;
        }

        static LocalProjectRef of(File parentDir, String name) {
            return new LocalProjectRef(parentDir, name, null);
        }

        static LocalProjectRef fail(String error) {
            return new LocalProjectRef(null, null, error);
        }

        public boolean ok() {
            return error == null;
        }

        /** The project's {@code .gpr} marker file. Only meaningful when {@link #ok()}. */
        public File markerFile() {
            return new File(parentDir, name + ProjectLocator.PROJECT_FILE_SUFFIX);
        }
    }

    /**
     * Resolve a local project path in any of the forms a caller can hold:
     *
     * <ul>
     *   <li>{@code <parent>/<name>.gpr} -- the marker file, what
     *       {@code /create_project} and {@code /list_projects} return;</li>
     *   <li>{@code <parent>/<name>.rep} -- the project data directory;</li>
     *   <li>{@code <parent>/<name>} -- Ghidra's parent-plus-name locator, which
     *       is what {@code /create_project} returned before #656 and what
     *       {@code ProjectLocator.toString()} prints. It is not on disk; it
     *       resolves when {@code <parent>/<name>.gpr} exists;</li>
     *   <li>a directory holding exactly one {@code .gpr}.</li>
     * </ul>
     *
     * <p>A directory holding several projects is refused with the candidates
     * listed, never resolved to whichever {@code listFiles} happened to return
     * first. So is a path that is both a locator and a directory of projects.
     */
    public static LocalProjectRef resolveLocalProject(String projectPath) {
        if (projectPath == null || projectPath.isBlank()) {
            return LocalProjectRef.fail("Project path required");
        }
        String gpr = ProjectLocator.PROJECT_FILE_SUFFIX;
        String rep = ProjectLocator.PROJECT_DIR_SUFFIX;
        File f = new File(projectPath.trim()).getAbsoluteFile();
        String fname = f.getName();
        File parent = f.getParentFile();

        if (fname.endsWith(gpr) || (fname.endsWith(rep) && f.isDirectory())) {
            String suffix = fname.endsWith(gpr) ? gpr : rep;
            String name = fname.substring(0, fname.length() - suffix.length());
            if (parent == null || !new File(parent, name + gpr).isFile()) {
                return LocalProjectRef.fail("Project not found: " + new File(parent, name + gpr).getPath());
            }
            return LocalProjectRef.of(parent, name);
        }

        boolean isLocator = parent != null && new File(parent, fname + gpr).isFile();
        List<File> contained = new ArrayList<>();
        if (f.isDirectory()) {
            File[] found = f.listFiles((dir, n) -> n.endsWith(gpr) && new File(dir, n).isFile());
            if (found != null) {
                contained.addAll(List.of(found));
                contained.sort((a, b) -> a.getName().compareTo(b.getName()));
            }
        }

        if (isLocator && !contained.isEmpty()) {
            return LocalProjectRef.fail("Ambiguous project path " + f.getPath() + ": it names the project "
                + new File(parent, fname + gpr).getPath() + " and is also a directory holding "
                + describe(contained) + ". Pass the .gpr path of the one you mean.");
        }
        if (isLocator) {
            return LocalProjectRef.of(parent, fname);
        }
        if (!f.isDirectory()) {
            return LocalProjectRef.fail("Project not found: " + f.getPath()
                + " is not a directory and " + fname + gpr + " does not exist beside it");
        }
        if (contained.isEmpty()) {
            return LocalProjectRef.fail("No .gpr file found in: " + f.getPath());
        }
        if (contained.size() > 1) {
            return LocalProjectRef.fail("Directory " + f.getPath() + " holds " + contained.size()
                + " Ghidra projects; pass the .gpr path of the one to open: " + describe(contained));
        }
        String only = contained.get(0).getName();
        return LocalProjectRef.of(f, only.substring(0, only.length() - gpr.length()));
    }

    private static String describe(List<File> gprFiles) {
        List<String> paths = new ArrayList<>();
        for (File g : gprFiles) {
            paths.add(g.getPath());
        }
        return paths.toString();
    }

    private OpenProjectResult openLocalProject(String projectPath) {
        try {
            LocalProjectRef ref = resolveLocalProject(projectPath);
            if (!ref.ok()) {
                Msg.error(this, ref.error);
                return OpenProjectResult.fail(ref.error);
            }
            File projectDir = ref.parentDir;
            String projectName = ref.name;

            String refusal = closeRefusal();
            if (refusal != null) {
                return OpenProjectResult.fail(refusal);
            }
            // Close existing project if any
            if (project != null) {
                closeProject();
            }

            // Go through the low-level ProjectManager so we can pass
            // resetOwner=true. GhidraProject.openProject(..., restore=true) only
            // toggles restoreDefault and hard-codes resetOwner=false, leaving
            // project.prp pinned to whichever username originally created the
            // project. That breaks .tar.gz round-trips between hosts (or between
            // a container running as root and a standalone Ghidra GUI). With
            // resetOwner=true, project.prp is rewritten to the current user on
            // every open.
            ProjectLocator locator = new ProjectLocator(projectDir.getAbsolutePath(), projectName);
            ProjectManager pm = new HeadlessProjectManager();
            ghidraProject = null;
            project = pm.openProject(locator, /*restoreDefault*/ true, /*resetOwner*/ true);

            if (project != null) {
                Msg.info(this, "Opened project: " + projectName + " from " + projectDir.getAbsolutePath());
                return OpenProjectResult.ok(projectName, false, null, projectDir.getAbsolutePath());
            }
            Msg.error(this, "Failed to open project: " + projectPath);
            return OpenProjectResult.fail("Failed to open project: " + projectPath);
        } catch (LockException e) {
            // Two JVMs cannot share one project dir — fail loud, don't corrupt.
            Msg.error(this, "Project locked (another Ghidra instance holds it): " + projectPath, e);
            return OpenProjectResult.fail(
                    "Project locked by another Ghidra instance: " + e.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Error opening project: " + projectPath, e);
            return OpenProjectResult.fail(
                    "Error opening project: " + e.getMessage());
        }
    }

    /**
     * Open-or-create a shared project bound to a Ghidra Server repository.
     *
     * <p>Same door as local open: the agent writes, so we need a real local
     * {@code .rep} for working copies — not a transient URL view.
     */
    private OpenProjectResult openSharedProject(String ghidraUrl, GhidraServerManager serverManager) {
        if (serverManager == null) {
            return OpenProjectResult.fail(
                    "Opening a ghidra:// URL requires the headless server manager "
                            + "(credentials via GHIDRA_SERVER_USER/PASSWORD, then /server/connect)");
        }

        final SharedProjectLocator.Parsed parsed;
        try {
            parsed = SharedProjectLocator.parseServerUrl(ghidraUrl);
        } catch (IllegalArgumentException e) {
            return OpenProjectResult.fail(e.getMessage());
        }

        final Path projectParent;
        try {
            projectParent = SharedProjectLocator.resolveProjectDir(parsed);
            Files.createDirectories(projectParent);
        } catch (IllegalArgumentException e) {
            return OpenProjectResult.fail(e.getMessage());
        } catch (Exception e) {
            return OpenProjectResult.fail(
                    "Cannot create shared project directory: " + e.getMessage());
        }

        final RepositoryAdapter repo;
        try {
            serverManager.ensureConnectedTo(parsed.host(), parsed.port());
            repo = serverManager.openRepository(parsed.repo());
            if (repo == null) {
                return OpenProjectResult.fail("Repository not found: " + parsed.repo());
            }
        } catch (Exception e) {
            return OpenProjectResult.fail(
                    "Server connection failed for " + parsed.host() + ":" + parsed.port()
                            + ": " + e.getMessage());
        }

        String refusal = closeRefusal();
        if (refusal != null) {
            return OpenProjectResult.fail(refusal);
        }
        if (project != null) {
            closeProject();
        }

        // Parent is keyed by host_port_repo; project name stays the repo name
        // so DomainFile paths match what analyzeHeadless imported.
        ProjectLocator locator =
                new ProjectLocator(projectParent.toAbsolutePath().toString(), parsed.repo());
        ProjectManager pm = new HeadlessProjectManager();
        ghidraProject = null;

        try {
            if (locator.exists() || pm.projectExists(locator)) {
                project = pm.openProject(locator, /*restoreDefault*/ true, /*resetOwner*/ true);
                Msg.info(this, "Opened shared project '" + parsed.repo()
                        + "' from " + projectParent);
            } else {
                // false = durable project (GUI "New Shared Project"), not transient.
                project = pm.createProject(locator, repo, false);
                Msg.info(this, "Created shared project '" + parsed.repo()
                        + "' at " + projectParent);
            }
        } catch (LockException e) {
            return OpenProjectResult.fail(
                    "Shared project directory locked by another Ghidra instance at "
                            + projectParent + ": " + e.getMessage()
                            + " (each JVM needs its own GHIDRA_MCP_SHARED_PROJECT_DIR)");
        } catch (Exception e) {
            Msg.error(this, "Failed to open/create shared project for " + ghidraUrl, e);
            return OpenProjectResult.fail(
                    "Failed to open/create shared project: " + e.getMessage());
        }

        if (project == null) {
            return OpenProjectResult.fail("ProjectManager returned null for " + ghidraUrl);
        }
        CheckoutLeases current = leases;
        if (current != null) {
            try {
                adoptCheckouts(project.getProjectData().getRootFolder(), current);
            } catch (IOException e) {
                Msg.warn(this, "Could not scan for existing checkouts: " + e.getMessage());
            }
        }
        return OpenProjectResult.ok(
                parsed.repo(), true, parsed.repo(), projectParent.toAbsolutePath().toString());
    }

    /**
     * Why the open project must not be closed now, or null when closing it loses nothing.
     * Saves what can be saved. Every request that closes the project asks this first.
     */
    public String closeRefusal() {
        if (project == null) {
            return null;
        }
        List<String> unsaved = saveAllForRelease();
        return unsaved.isEmpty() ? null
            : "The open project '" + getProjectName() + "' was not closed, because edits to these "
                + "programs cannot be saved and would be lost: " + String.join(", ", unsaved)
                + ". To discard them, call close_program with save=false on each, then try again.";
    }

    /**
     * Close the current project, dropping edits that cannot be saved: see {@link #closeRefusal}.
     */
    public void closeProject() {
        if (ghidraProject != null) {
            try {
                // Close all programs from this project first
                releaseAll();
                ghidraProject.close();
                Msg.info(this, "Closed project");
            } catch (Exception e) {
                Msg.warn(this, "Error closing project: " + e.getMessage());
            }
            ghidraProject = null;
            project = null;
        } else if (project != null) {
            try {
                releaseAll();
                project.close();
                Msg.info(this, "Closed project");
            } catch (Exception e) {
                Msg.warn(this, "Error closing project: " + e.getMessage());
            }
            project = null;
        }
    }

    /**
     * Check if a project is currently open.
     *
     * @return true if a project is open
     */
    public boolean hasProject() {
        return project != null;
    }

    /**
     * Get the name of the current project.
     *
     * @return Project name or null if no project is open
     */
    public String getProjectName() {
        return project != null ? project.getName() : null;
    }

    /**
     * The open project's {@code .gpr} marker file -- the path that reopens it
     * through {@code /open_project} or {@code --project} -- or null if none is open.
     */
    public File getProjectMarkerFile() {
        return project != null ? project.getProjectLocator().getMarkerFile() : null;
    }

    /**
     * Creates a new Ghidra project.
     *
     * @param parentDir The parent directory for the new project
     * @param name The name of the new project
     * @return true if the project was created successfully
     */
    public boolean createProject(String parentDir, String name) {
        try {
            File dir = new File(parentDir);
            if (!dir.exists()) {
                Msg.error(this, "Parent directory not found: " + parentDir);
                return false;
            }
            if (project != null) {
                closeProject();
            }
            ghidraProject = GhidraProject.createProject(parentDir, name, false);
            project = ghidraProject.getProject();
            Msg.info(this, "Created project: " + name + " in " + parentDir);
            return project != null;
        } catch (Exception e) {
            Msg.error(this, "Error creating project: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Deletes a Ghidra project by path.
     *
     * @param projectPath Path to the .gpr file or project directory
     * @return true if the project was deleted successfully
     */
    public boolean deleteProject(String projectPath) {
        try {
            // Same resolver as open, so a path deletes the project it would open --
            // and a directory of several projects deletes nothing rather than
            // whichever one came first.
            LocalProjectRef ref = resolveLocalProject(projectPath);
            if (!ref.ok()) {
                Msg.error(this, "Not deleting: " + ref.error);
                return false;
            }
            String projectName = ref.name;
            ProjectLocator locator = new ProjectLocator(ref.parentDir.getAbsolutePath(), projectName);
            // Close if this is the currently open project
            if (project != null && locator.equals(project.getProjectLocator())) {
                closeProject();
            }
            // Delete project files (marker file + project directory)
            java.io.File markerFile = locator.getMarkerFile();
            java.io.File projectDirFile = locator.getProjectDir();
            if (markerFile.exists()) markerFile.delete();
            deleteRecursive(projectDirFile);
            Msg.info(this, "Deleted project: " + projectName);
            return true;
        } catch (Exception e) {
            Msg.error(this, "Error deleting project: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Scan a directory for .gpr files and return a list of ProjectInfo objects.
     *
     * @param searchDir The directory to search, or null/empty for the user home directory
     * @return List of ProjectInfo objects representing found projects
     */
    public List<ProjectInfo> listProjects(String searchDir) {
        List<ProjectInfo> result = new ArrayList<>();
        try {
            File dir = searchDir != null && !searchDir.isEmpty() ? new File(searchDir) : new File(System.getProperty("user.home"));
            if (!dir.exists() || !dir.isDirectory()) {
                return result;
            }
            scanForProjects(dir, result, 0, 3);
        } catch (Exception e) {
            Msg.error(this, "Error listing projects: " + e.getMessage(), e);
        }
        return result;
    }

    private void scanForProjects(File dir, List<ProjectInfo> result, int depth, int maxDepth) {
        if (depth > maxDepth) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".gpr")) {
                String name = f.getName().replace(".gpr", "");
                boolean active = project != null && name.equals(project.getName());
                result.add(new ProjectInfo(name, f.getAbsolutePath(), active));
            } else if (f.isDirectory() && depth < maxDepth) {
                scanForProjects(f, result, depth + 1, maxDepth);
            }
        }
    }

    /**
     * Information about a Ghidra project found on disk.
     */
    public static class ProjectInfo {
        public final String name;
        public final String path;
        public final boolean active;

        public ProjectInfo(String name, String path, boolean active) {
            this.name = name;
            this.path = path;
            this.active = active;
        }
    }

    private void deleteRecursive(java.io.File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            java.io.File[] children = f.listFiles();
            if (children != null) for (java.io.File child : children) deleteRecursive(child);
        }
        f.delete();
    }

    /**
     * Concrete handle on {@link DefaultProjectManager} \u2014 its constructor is
     * protected so we cannot instantiate it directly. Mirrors the inner class
     * used by Ghidra's own headless analyzer.
     */
    private static final class HeadlessProjectManager extends DefaultProjectManager {
        HeadlessProjectManager() {
            super();
        }
    }
}
