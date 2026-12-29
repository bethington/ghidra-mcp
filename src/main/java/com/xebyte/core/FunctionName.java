package com.xebyte.core;

import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.SymbolPathParser;
import ghidra.program.model.listing.CircularDependencyException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

import java.util.List;

/**
 * A new name for a function, as a caller writes it (#737). {@code Base::Hangar::LoadEntry} is
 * the function {@code LoadEntry} in {@code Base::Hangar}; a plain name says nothing about the
 * namespace. Every tool that names a function goes through here, so none of them stores the
 * separators as part of the simple name.
 *
 * @param text the name as given
 * @param namespacePath the namespaces, or null for a plain name; empty for {@code Global::Name}
 * @param simpleName the function's own name
 */
record FunctionName(String text, String namespacePath, String simpleName) {

    /** @throws Refusal when a part between the separators is missing */
    static FunctionName parse(Program program, String text) {
        List<String> path = text.isBlank() ? List.of("") : SymbolPathParser.parse(text);
        if (path.stream().anyMatch(part -> part.isBlank() || part.startsWith(":"))) {
            throw new Refusal("Incomplete qualified name '" + text
                    + "': every part between '::' needs a name, like Namespace::Class::Function");
        }
        if (path.size() == 1) {
            return new FunctionName(text, null, text);
        }
        // Ghidra would create a second namespace called "Global".
        int root = path.getFirst().equals(program.getGlobalNamespace().getName()) ? 1 : 0;
        return new FunctionName(text,
                String.join(Namespace.DELIMITER, path.subList(root, path.size() - 1)), path.getLast());
    }

    boolean qualified() {
        return namespacePath != null;
    }

    /** Whether the function already has this name, in this namespace if one is given. */
    boolean isNameOf(Function function) {
        if (!function.getName().equals(simpleName)) {
            return false;
        }
        Namespace parent = function.getParentNamespace();
        return !qualified() || namespacePath.equals(parent.isGlobal() ? "" : parent.getName(true));
    }

    /** Name the function, creating the namespaces that are missing. Call inside a transaction. */
    void applyTo(Function function) throws InvalidInputException, DuplicateNameException {
        if (!qualified()) {
            function.setName(simpleName, SourceType.USER_DEFINED);
            return;
        }
        Program program = function.getProgram();
        Namespace namespace = namespacePath.isEmpty() ? program.getGlobalNamespace()
                : NamespaceUtils.createNamespaceHierarchy(namespacePath, null, program, SourceType.USER_DEFINED);
        try {
            function.getSymbol().setNameAndNamespace(simpleName, namespace, SourceType.USER_DEFINED);
        } catch (CircularDependencyException e) {
            throw new InvalidInputException(e.getMessage());
        }
    }
}
