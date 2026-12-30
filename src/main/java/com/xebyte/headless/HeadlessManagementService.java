package com.xebyte.headless;

import com.xebyte.core.*;
import ghidra.framework.model.ProjectLocator;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

import java.io.File;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Program and project management endpoints for headless mode.
 * Only passed to AnnotationScanner in GhidraMCPHeadlessServer,
 * so this category is absent from the GUI plugin schema.
 */
@McpToolGroup(value = "headless", description = "Headless server program management (no GUI required)")
public class HeadlessManagementService {

    private final HeadlessProgramProvider programProvider;
    private final GhidraServerManager serverManager;

    public HeadlessManagementService(HeadlessProgramProvider programProvider,
                                     GhidraServerManager serverManager) {
        this.programProvider = programProvider;
        this.serverManager = serverManager;
    }

    // ========================================================================
    // Filesystem containment
    // ========================================================================

    /**
     * Resolve a caller-supplied filesystem path against {@code GHIDRA_MCP_FILE_ROOT},
     * matching the containment /import_file applies. Returns the
     * canonical {@link File} when allowed, or {@code null} (after a server-side
     * log that keeps the configured root out of the client response) when a root
     * is configured and the path escapes it. With no root set the path is
     * returned canonicalized — pre-v5.4.1 behavior, so general users are
     * unaffected.
     */
    private File resolveWithinRootOrLog(String userPath, String endpoint) {
        SecurityConfig security = SecurityConfig.getInstance();
        Path resolved = security.resolveWithinFileRoot(userPath);
        if (resolved == null) {
            Msg.warn(this, "Rejected " + endpoint + " for '" + userPath
                + "': outside configured GHIDRA_MCP_FILE_ROOT (" + security.getFileRoot() + ")");
            return null;
        }
        return resolved.toFile();
    }

    private static final String FILE_ROOT_DENY =
        "Access denied: path is outside the configured file root";

    /**
     * Resolve a local project path (any form {@link HeadlessProgramProvider#resolveLocalProject}
     * accepts) and check the PROJECT is inside the file root, not just the string the caller
     * typed. The locator form names its parent's contents: {@code <root>} itself resolves
     * to {@code <root>/../<root-name>.gpr}, outside the root.
     *
     * @return the project's {@code .gpr} path, or an error response in {@code err[0]}
     */
    private String resolveProjectWithinRoot(File contained, String endpoint, Response[] err) {
        HeadlessProgramProvider.LocalProjectRef ref =
            HeadlessProgramProvider.resolveLocalProject(contained.getPath());
        if (!ref.ok()) {
            err[0] = Response.err(ref.error);
            return null;
        }
        File marker = ref.markerFile();
        File dataDir = new File(ref.parentDir, ref.name + ProjectLocator.PROJECT_DIR_SUFFIX);
        if (resolveWithinRootOrLog(marker.getPath(), endpoint) == null
                || resolveWithinRootOrLog(dataDir.getPath(), endpoint) == null) {
            err[0] = Response.err(FILE_ROOT_DENY);
            return null;
        }
        return marker.getAbsolutePath();
    }

    // ========================================================================
    // Project management
    // ========================================================================

    @McpTool(path = "/create_project", dryRun = false, method = "POST",
            description = "Create a new Ghidra project and make it the open project. Ghidra stores a "
                + "project as two siblings in parentDir: the marker file <name>.gpr and the data "
                + "directory <name>.rep. The response's path is the .gpr file, which /open_project "
                + "and the headless server's --project option both accept.",
            category = "headless", access = ToolAccess.WRITE)
    public Response createProject(
            @Param(value = "parentDir", source = ParamSource.BODY,
                   description = "Existing filesystem directory that will CONTAIN the new project, e.g. "
                               + "C:/ghidra_projects. It must resolve inside the server's configured file "
                               + "root or the call is denied.") String parentDir,
            @Param(value = "name", source = ParamSource.BODY,
                   description = "Project name. Creates parentDir/<name>.gpr and parentDir/<name>.rep; "
                               + "the response returns the .gpr path as path, plus parent_dir and "
                               + "name.") String name) {
        if (parentDir == null || parentDir.isEmpty()) return Response.err("parentDir required");
        if (name == null || name.isEmpty()) return Response.err("name required");
        File parent = resolveWithinRootOrLog(parentDir, "/create_project");
        if (parent == null) return Response.err(FILE_ROOT_DENY);
        parentDir = parent.getPath();
        try {
            String refusal = programProvider.closeRefusal();
            if (refusal != null) {
                return Response.err(refusal);
            }
            boolean ok = programProvider.createProject(parentDir, name);
            if (ok) {
                // The marker file, not parentDir/name: that is Ghidra's locator form and
                // names nothing on disk, so handing it back made create -> open fail (#656).
                File marker = programProvider.getProjectMarkerFile();
                if (marker == null) {
                    marker = new File(parentDir, name + ProjectLocator.PROJECT_FILE_SUFFIX);
                }
                return Response.ok(JsonHelper.mapOf(
                    "success", true,
                    "name", name,
                    "path", marker.getAbsolutePath(),
                    "parent_dir", parentDir));
            }
            return Response.err("Failed to create project");
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }

    // Both below were hand-coded routes on the server until 7.0, outside the file-root
    // allow-list every filesystem-touching sibling here applies -- including a
    // recursive project DELETE. They take the same check now.

    @McpTool(path = "/list_projects", description = "Find Ghidra projects (.gpr) in a directory", category = "project", access = ToolAccess.READ_ONLY)
    public Response listProjects(
            @Param(value = "searchDir", defaultValue = "",
                   description = "Directory to search for .gpr files. Omit for the server user's home "
                               + "directory. Must resolve inside the configured file root.") String searchDir) {
        String dir = searchDir == null || searchDir.isEmpty()
            ? System.getProperty("user.home") : searchDir;
        File resolved = resolveWithinRootOrLog(dir, "/list_projects");
        if (resolved == null) return Response.err(FILE_ROOT_DENY);
        try {
            List<Map<String, Object>> projects = new java.util.ArrayList<>();
            for (HeadlessProgramProvider.ProjectInfo p : programProvider.listProjects(resolved.getPath())) {
                projects.add(JsonHelper.mapOf("name", p.name, "path", p.path, "active", p.active));
            }
            return ServiceUtils.listed("projects", projects);
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }

    @McpTool(path = "/delete_project", dryRun = false, method = "POST", description = "Delete a Ghidra project from disk", category = "project", access = ToolAccess.DESTRUCTIVE)
    public Response deleteProject(
            @Param(value = "projectPath", source = ParamSource.BODY,
                   description = "The project's .gpr file, its parentDir/name locator, or a directory "
                               + "holding exactly one .gpr (a directory holding several is refused). "
                               + "Must resolve inside the configured file root.") String projectPath) {
        if (projectPath == null || projectPath.isEmpty()) return Response.err("projectPath required");
        File resolved = resolveWithinRootOrLog(projectPath, "/delete_project");
        if (resolved == null) return Response.err(FILE_ROOT_DENY);
        Response[] err = {null};
        String marker = resolveProjectWithinRoot(resolved, "/delete_project", err);
        if (marker == null) return err[0];
        try {
            if (programProvider.deleteProject(marker)) {
                return Response.ok(JsonHelper.mapOf("success", true, "deleted", marker));
            }
            return Response.err("Failed to delete project");
        } catch (Exception e) {
            return ServiceUtils.fail(e);
        }
    }

    @McpTool(path = "/open_project", dryRun = false, method = "POST",
            description = "Open a Ghidra project: a local .gpr/directory, or a shared "
                + "Ghidra Server repository via ghidra://host[:port]/repo (creates a "
                + "persistent local shared project under ~/.ghidra-mcp/shared-projects/ "
                + "keyed by host_port_repo, overridable with GHIDRA_MCP_SHARED_PROJECT_DIR). "
                + "Does not auto-open repository files — max ~5 shared-server programs open "
                + "at once; opening 20+ crashes Ghidra. Requires /server/connect first for "
                + "URL opens. The local tree mirrors YOUR working copy (not other users' "
                + "checkins until you refresh).",
            category = "headless", access = ToolAccess.WRITE)
    public Response openProject(
            @Param(value = "path", source = ParamSource.BODY,
                   description = "Path to an existing project: its .gpr file (what "
                               + "/create_project and /list_projects return), its parentDir/name "
                               + "locator, a directory holding exactly one .gpr (a directory "
                               + "holding several is refused with the candidates listed), or a "
                               + "ghidra://host[:port]/repo URL for a shared Ghidra Server "
                               + "repository.") String projectPath) {
        if (projectPath == null || projectPath.isEmpty()) {
            return Response.err("Project path required");
        }
        // A local path is a filesystem path, so it stays under GHIDRA_MCP_FILE_ROOT like the
        // other filesystem endpoints; a ghidra:// URL names a server repository instead.
        if (!projectPath.startsWith("ghidra://")) {
            File local = resolveWithinRootOrLog(projectPath, "/open_project");
            if (local == null) {
                return Response.err(FILE_ROOT_DENY);
            }
            Response[] err = {null};
            projectPath = resolveProjectWithinRoot(local, "/open_project", err);
            if (projectPath == null) {
                return err[0];
            }
        }
        HeadlessProgramProvider.OpenProjectResult result =
            programProvider.openProject(projectPath, serverManager);
        if (result.success) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("success", true);
            body.put("project", result.projectName);
            body.put("shared", result.shared);
            if (result.repository != null) {
                body.put("repository", result.repository);
            }
            if (result.localProjectDir != null) {
                body.put("local_project_dir", result.localProjectDir);
            }
            return Response.ok(body);
        }
        return Response.err(result.error != null ? result.error
                : ("Failed to open project: " + projectPath));
    }

    @McpTool(path = "/close_project", dryRun = false, method = "POST",
            description = "Save the open programs and close the currently open project. Refused while a "
                + "program has edits that cannot be saved; close_program with save=false discards them.",
            category = "headless", access = ToolAccess.DESTRUCTIVE)
    public Response closeProject() {
        if (!programProvider.hasProject()) {
            return Response.err("No project currently open");
        }
        String refusal = programProvider.closeRefusal();
        if (refusal != null) {
            return Response.err(refusal);
        }
        String projectName = programProvider.getProjectName();
        programProvider.closeProject();
        return Response.ok(JsonHelper.mapOf("success", true, "closed", projectName));
    }

    // ========================================================================
    // Server status
    // ========================================================================

}
