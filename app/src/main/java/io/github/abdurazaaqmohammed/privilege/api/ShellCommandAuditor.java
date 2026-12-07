/*
 * This file is part of MP Manager.
 *
 * MP Manager is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Shell tokenization and static command-auditing logic adapted from
 * OpenManager's CommandGuard and ShellScriptAuditor (GPL-3.0, uamo11/OpenManager).
 */
package io.github.abdurazaaqmohammed.privilege.api;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java static analyzer for shell commands and scripts executed in Command Shell or elevated
 * root contexts. Respects quoting, comments, pipelines, variable assignments, command wrappers
 * ({@code su -c}, {@code sh -c}, {@code busybox}, {@code toybox}), subshells, and output
 * redirections.
 */
public final class ShellCommandAuditor {

    private static final String UNK = "\u0000UNK\u0000";

    public enum FindingCategory {
        MOUNT_SYSTEM,
        RAW_BLOCK_WRITE,
        FORMAT_OR_WIPE,
        SYSTEM_DESTRUCTIVE,
        POWER_OR_KERNEL,
        NETWORK_PIPE_EXEC
    }

    public static final class Finding {
        @NonNull
        public final FindingCategory category;
        public final int line;
        public final boolean dfrootCritical;
        @NonNull
        public final String description;
        @NonNull
        public final String snippet;

        public Finding(@NonNull FindingCategory category,
                       int line,
                       boolean dfrootCritical,
                       @NonNull String description,
                       @NonNull String snippet) {
            this.category = category;
            this.line = line;
            this.dfrootCritical = dfrootCritical;
            this.description = description;
            this.snippet = snippet;
        }
    }

    public static final class AuditResult {
        @NonNull
        public final List<Finding> findings;

        public AuditResult(@NonNull List<Finding> findings) {
            this.findings = Collections.unmodifiableList(new ArrayList<>(findings));
        }

        public boolean hasHighRiskFindings() {
            return !findings.isEmpty();
        }

        public boolean requiresProtection() {
            return !findings.isEmpty();
        }

        public boolean hasDfrootCritical() {
            for (Finding f : findings) {
                if (f.dfrootCritical) return true;
            }
            return false;
        }

        @NonNull
        public List<String> getDescriptions() {
            Set<String> unique = new LinkedHashSet<>();
            for (Finding f : findings) {
                unique.add("Line " + f.line + ": " + f.description);
            }
            return new ArrayList<>(unique);
        }

        @NonNull
        public List<String> getSnippets() {
            Set<String> unique = new LinkedHashSet<>();
            for (Finding f : findings) {
                if (!f.snippet.isEmpty()) unique.add(f.snippet);
            }
            return new ArrayList<>(unique);
        }
    }

    private static final Set<String> SHELLS = setOf("sh", "bash", "ash", "dash", "zsh", "mksh", "ksh");
    private static final Set<String> PREFIXES = setOf("command", "builtin", "exec", "nohup", "time", "stdbuf", "setsid");
    private static final Set<String> DECODERS = setOf("base64", "xxd", "openssl", "uudecode", "base32");
    private static final Set<String> DOWNLOADERS = setOf("curl", "wget", "nc", "netcat", "ncat", "socat", "aria2c");
    private static final Set<String> FORMAT_TOOLS = setOf(
            "mkfs", "mke2fs", "newfs_msdos", "mkdosfs", "wipefs", "blkdiscard", "fdisk",
            "sfdisk", "sgdisk", "gdisk", "parted", "make_ext4fs", "make_f2fs", "mkfs.ext4",
            "mkfs.f2fs", "mkfs.vfat", "mkfs.fat", "mkfs.exfat", "mkfs.ntfs", "flash_image",
            "erase_image", "wipe", "mkswap");
    private static final Set<String> POWER_TOOLS = setOf("reboot", "shutdown", "poweroff", "halt", "sys_reboot");
    private static final Set<String> KERNEL_OR_POLICY_TOOLS = setOf(
            "insmod", "rmmod", "modprobe", "setenforce", "magiskpolicy", "supolicy", "chroot", "pivot_root");
    private static final Set<String> KEYWORDS = setOf(
            "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "esac");

    private ShellCommandAuditor() {
    }

    @NonNull
    public static AuditResult audit(@Nullable String script) {
        if (script == null || script.trim().isEmpty()) {
            return new AuditResult(Collections.emptyList());
        }
        String[] rawLines = script.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        Evaluator evaluator = new Evaluator(Arrays.asList(rawLines));
        evaluator.run(script, new Env(null, new HashMap<>()), 1, null, 0);
        return new AuditResult(evaluator.findings);
    }

    private static Set<String> setOf(String... items) {
        return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(items)));
    }

    private static String baseName(String pathOrCmd) {
        if (pathOrCmd == null) return "";
        int idx = pathOrCmd.lastIndexOf('/');
        return idx >= 0 ? pathOrCmd.substring(idx + 1) : pathOrCmd;
    }

    // -------------------------------------------------------------------------
    // Lexer
    // -------------------------------------------------------------------------

    private interface Part {
    }

    private static final class LitPart implements Part {
        final String text;
        final boolean quoted;

        LitPart(String text, boolean quoted) {
            this.text = text;
            this.quoted = quoted;
        }
    }

    private static final class VarPart implements Part {
        final String name;
        final String defaultVal;
        final boolean quoted;

        VarPart(String name, @Nullable String defaultVal, boolean quoted) {
            this.name = name;
            this.defaultVal = defaultVal;
            this.quoted = quoted;
        }
    }

    private static final class SubPart implements Part {
        final String inner;

        SubPart(String inner) {
            this.inner = inner;
        }
    }

    private static final class UnknownPart implements Part {
    }

    private static final class Word {
        final List<Part> parts;
        final int line;

        Word(List<Part> parts, int line) {
            this.parts = parts;
            this.line = line;
        }

        @Nullable
        String literalOrNull() {
            StringBuilder sb = new StringBuilder();
            for (Part p : parts) {
                if (!(p instanceof LitPart lit)) return null;
                sb.append(lit.text);
            }
            return sb.toString();
        }

        boolean hasOnlyLiterals() {
            for (Part p : parts) {
                if (!(p instanceof LitPart)) return false;
            }
            return true;
        }
    }

    private interface Tok {
        int line();
    }

    private static final class WordTok implements Tok {
        final Word word;

        WordTok(Word word) {
            this.word = word;
        }

        @Override
        public int line() {
            return word.line;
        }
    }

    private static final class OpTok implements Tok {
        final String op;
        final int line;

        OpTok(String op, int line) {
            this.op = op;
            this.line = line;
        }

        @Override
        public int line() {
            return line;
        }
    }

    private static final class RedirTok implements Tok {
        final String op;
        final Word target;
        final String hereBody;
        final int hereLine;
        final int line;

        RedirTok(String op, Word target, @Nullable String hereBody, int hereLine, int line) {
            this.op = op;
            this.target = target;
            this.hereBody = hereBody;
            this.hereLine = hereLine;
            this.line = line;
        }

        @Override
        public int line() {
            return line;
        }
    }

    private static final class Lexer {
        private final String s;
        private final int n;
        private int i = 0;
        private int line;

        Lexer(String input, int baseLine) {
            this.s = input;
            this.n = input.length();
            this.line = baseLine;
        }

        List<Tok> lex() {
            List<Tok> tokens = new ArrayList<>();
            while (i < n) {
                skipHorizontalWs();
                if (i >= n) break;
                char c = s.charAt(i);
                if (c == '\\' && i + 1 < n && s.charAt(i + 1) == '\n') {
                    i += 2;
                    line++;
                    continue;
                }
                if (c == '\n') {
                    tokens.add(new OpTok("\n", line));
                    i++;
                    line++;
                    // Drain any pending heredocs queued previously? Handled eagerly on <<.
                    continue;
                }
                if (c == '#') {
                    while (i < n && s.charAt(i) != '\n') i++;
                    continue;
                }
                if (isSepStart(c)) {
                    String op = readOp();
                    tokens.add(new OpTok(op, line));
                    continue;
                }
                if (c == '<' || c == '>' || (Character.isDigit(c) && i + 1 < n && (s.charAt(i + 1) == '>' || s.charAt(i + 1) == '<'))) {
                    RedirTok redir = readRedir();
                    if (redir != null) tokens.add(redir);
                    continue;
                }
                Word word = readWord();
                if (word != null) tokens.add(new WordTok(word));
            }
            return tokens;
        }

        private void skipHorizontalWs() {
            while (i < n) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\r') i++;
                else break;
            }
        }

        private boolean isSepStart(char c) {
            return c == ';' || c == '|' || c == '&' || c == '(' || c == ')';
        }

        private String readOp() {
            char c = s.charAt(i);
            if (i + 1 < n) {
                String two = s.substring(i, i + 2);
                if ("&&".equals(two) || "||".equals(two) || "|&".equals(two)
                        || ";;".equals(two) || ";&".equals(two)) {
                    i += 2;
                    return two;
                }
            }
            i++;
            return String.valueOf(c);
        }

        @Nullable
        private RedirTok readRedir() {
            int startLine = line;
            if (Character.isDigit(s.charAt(i))) i++;
            String op;
            if (s.startsWith("<<<", i)) {
                op = "<<<";
                i += 3;
            } else if (s.startsWith("<<-", i)) {
                op = "<<";
                i += 3;
            } else if (s.startsWith("<<", i) || s.startsWith(">>", i)
                    || s.startsWith(">&", i) || s.startsWith("<&", i)) {
                op = s.substring(i, i + 2);
                i += 2;
            } else {
                op = String.valueOf(s.charAt(i));
                i++;
            }
            skipHorizontalWs();
            Word target = readWord();
            if ("<<".equals(op) && target != null) {
                String delim = target.literalOrNull();
                if (delim != null && !delim.isEmpty()) {
                    // Consume rest of current line before reading here-doc body, if newline exists
                    int savePos = i;
                    int saveLine = line;
                    while (i < n && s.charAt(i) != '\n') i++;
                    if (i < n && s.charAt(i) == '\n') {
                        i++;
                        line++;
                        int bodyStartLine = line;
                        StringBuilder body = new StringBuilder();
                        while (i < n) {
                            int lineEnd = s.indexOf('\n', i);
                            String rawLine = lineEnd >= 0 ? s.substring(i, lineEnd) : s.substring(i);
                            if (rawLine.trim().equals(delim)) {
                                i = lineEnd >= 0 ? lineEnd + 1 : n;
                                if (lineEnd >= 0) line++;
                                break;
                            }
                            body.append(rawLine).append('\n');
                            line++;
                            i = lineEnd >= 0 ? lineEnd + 1 : n;
                        }
                        return new RedirTok(op, target, body.toString(), bodyStartLine, startLine);
                    }
                    i = savePos;
                    line = saveLine;
                }
            }
            return new RedirTok(op, target, null, startLine, startLine);
        }

        @Nullable
        private Word readWord() {
            int startLine = line;
            List<Part> parts = new ArrayList<>();
            while (i < n) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n'
                        || isSepStart(c) || c == '<' || c == '>') {
                    break;
                }
                if (c == '\\') {
                    i++;
                    if (i < n) {
                        if (s.charAt(i) == '\n') {
                            i++;
                            line++;
                            continue;
                        }
                        parts.add(new LitPart(String.valueOf(s.charAt(i)), true));
                        i++;
                    }
                    continue;
                }
                if (c == '\'') {
                    i++;
                    StringBuilder sb = new StringBuilder();
                    while (i < n && s.charAt(i) != '\'') {
                        if (s.charAt(i) == '\n') line++;
                        sb.append(s.charAt(i));
                        i++;
                    }
                    if (i < n) i++;
                    parts.add(new LitPart(sb.toString(), true));
                    continue;
                }
                if (c == '$' && i + 1 < n && s.charAt(i + 1) == '\'') {
                    i += 2;
                    StringBuilder sb = new StringBuilder();
                    while (i < n && s.charAt(i) != '\'') {
                        char sc = s.charAt(i);
                        if (sc == '\\' && i + 1 < n) {
                            i++;
                            char esc = s.charAt(i);
                            if (esc == 'n') sb.append('\n');
                            else if (esc == 't') sb.append('\t');
                            else sb.append(esc);
                        } else {
                            if (sc == '\n') line++;
                            sb.append(sc);
                        }
                        i++;
                    }
                    if (i < n) i++;
                    parts.add(new LitPart(sb.toString(), true));
                    continue;
                }
                if (c == '"') {
                    readDoubleQuoted(parts);
                    continue;
                }
                if (c == '$') {
                    parts.add(readDollar(false));
                    continue;
                }
                if (c == '`') {
                    parts.add(readBacktick());
                    continue;
                }
                StringBuilder lit = new StringBuilder();
                while (i < n) {
                    char ch = s.charAt(i);
                    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
                            || ch == '\'' || ch == '"' || ch == '\\' || ch == '$' || ch == '`'
                            || isSepStart(ch) || ch == '<' || ch == '>') {
                        break;
                    }
                    lit.append(ch);
                    i++;
                }
                if (lit.length() > 0) parts.add(new LitPart(lit.toString(), false));
            }
            return parts.isEmpty() ? null : new Word(parts, startLine);
        }

        private void readDoubleQuoted(List<Part> parts) {
            i++;
            StringBuilder lit = new StringBuilder();
            while (i < n && s.charAt(i) != '"') {
                char c = s.charAt(i);
                if (c == '\\' && i + 1 < n) {
                    char next = s.charAt(i + 1);
                    if (next == '\n') {
                        i += 2;
                        line++;
                        continue;
                    }
                    if (next == '"' || next == '\\' || next == '$' || next == '`') {
                        lit.append(next);
                        i += 2;
                        continue;
                    }
                    lit.append(c);
                    i++;
                    continue;
                }
                if (c == '$') {
                    if (lit.length() > 0) {
                        parts.add(new LitPart(lit.toString(), true));
                        lit.setLength(0);
                    }
                    parts.add(readDollar(true));
                    continue;
                }
                if (c == '`') {
                    if (lit.length() > 0) {
                        parts.add(new LitPart(lit.toString(), true));
                        lit.setLength(0);
                    }
                    parts.add(readBacktick());
                    continue;
                }
                if (c == '\n') line++;
                lit.append(c);
                i++;
            }
            if (i < n) i++;
            parts.add(new LitPart(lit.toString(), true));
        }

        private Part readDollar(boolean quoted) {
            i++; // skip '$'
            if (i >= n) return new LitPart("$", quoted);
            char c = s.charAt(i);
            if (c == '(') {
                i++;
                if (i < n && s.charAt(i) == '(') {
                    i++;
                    int depth = 2;
                    while (i < n && depth > 0) {
                        char ac = s.charAt(i);
                        if (ac == '\n') line++;
                        else if (ac == '(') depth++;
                        else if (ac == ')') depth--;
                        i++;
                    }
                    return new UnknownPart();
                }
                StringBuilder inner = new StringBuilder();
                int depth = 1;
                while (i < n && depth > 0) {
                    char sc = s.charAt(i);
                    if (sc == '\n') line++;
                    if (sc == '\'') {
                        inner.append(sc);
                        i++;
                        while (i < n && s.charAt(i) != '\'') {
                            if (s.charAt(i) == '\n') line++;
                            inner.append(s.charAt(i++));
                        }
                        if (i < n) inner.append(s.charAt(i++));
                        continue;
                    }
                    if (sc == '"') {
                        inner.append(sc);
                        i++;
                        while (i < n && s.charAt(i) != '"') {
                            if (s.charAt(i) == '\\' && i + 1 < n) {
                                inner.append(s.charAt(i++));
                            }
                            if (i < n) {
                                if (s.charAt(i) == '\n') line++;
                                inner.append(s.charAt(i++));
                            }
                        }
                        if (i < n) inner.append(s.charAt(i++));
                        continue;
                    }
                    if (sc == '(') depth++;
                    else if (sc == ')') {
                        depth--;
                        if (depth == 0) {
                            i++;
                            break;
                        }
                    }
                    inner.append(sc);
                    i++;
                }
                return new SubPart(inner.toString());
            }
            if (c == '{') {
                i++;
                StringBuilder raw = new StringBuilder();
                int depth = 1;
                while (i < n && depth > 0) {
                    char bc = s.charAt(i);
                    if (bc == '\n') line++;
                    else if (bc == '{') depth++;
                    else if (bc == '}') {
                        depth--;
                        if (depth == 0) {
                            i++;
                            break;
                        }
                    }
                    raw.append(bc);
                    i++;
                }
                String body = raw.toString();
                int defIdx = body.indexOf(":-");
                if (defIdx > 0) {
                    return new VarPart(body.substring(0, defIdx), body.substring(defIdx + 2), quoted);
                }
                return new VarPart(body, null, quoted);
            }
            if (Character.isLetterOrDigit(c) || c == '_') {
                StringBuilder name = new StringBuilder();
                while (i < n && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '_')) {
                    name.append(s.charAt(i++));
                }
                return new VarPart(name.toString(), null, quoted);
            }
            if ("?*@#-$!".indexOf(c) >= 0) {
                i++;
                return new UnknownPart();
            }
            return new LitPart("$", quoted);
        }

        private Part readBacktick() {
            i++;
            StringBuilder inner = new StringBuilder();
            while (i < n && s.charAt(i) != '`') {
                char bc = s.charAt(i);
                if (bc == '\\' && i + 1 < n) {
                    i++;
                    inner.append(s.charAt(i));
                } else {
                    if (bc == '\n') line++;
                    inner.append(bc);
                }
                i++;
            }
            if (i < n) i++;
            return new SubPart(inner.toString());
        }
    }

    // -------------------------------------------------------------------------
    // Parser
    // -------------------------------------------------------------------------

    private static final class Redir {
        final String op;
        @Nullable
        final Word target;
        @Nullable
        final String hereBody;
        final int hereLine;

        Redir(String op, @Nullable Word target, @Nullable String hereBody, int hereLine) {
            this.op = op;
            this.target = target;
            this.hereBody = hereBody;
            this.hereLine = hereLine;
        }
    }

    private static final class Command {
        final List<Word> words;
        final List<Redir> redirects;
        final int line;

        Command(List<Word> words, List<Redir> redirects, int line) {
            this.words = words;
            this.redirects = redirects;
            this.line = line;
        }
    }

    private static List<List<Command>> parsePipelines(List<Tok> tokens) {
        List<List<Command>> pipelines = new ArrayList<>();
        List<Command> stage = new ArrayList<>();
        List<Word> words = new ArrayList<>();
        List<Redir> redirs = new ArrayList<>();
        int line = -1;
        int caseDepth = 0;
        boolean inPattern = false;

        for (Tok tok : tokens) {
            if (inPattern) {
                if (tok instanceof WordTok wt && "esac".equals(wt.word.literalOrNull())) {
                    caseDepth--;
                    inPattern = false;
                } else if (tok instanceof OpTok ot && ")".equals(ot.op)) {
                    inPattern = false;
                }
                continue;
            }
            if (tok instanceof WordTok wt) {
                String lit = wt.word.literalOrNull();
                if (words.isEmpty() && redirs.isEmpty() && lit != null && KEYWORDS.contains(lit)) {
                    if ("esac".equals(lit) && caseDepth > 0) caseDepth--;
                    continue;
                }
                if (line < 0) line = wt.word.line;
                words.add(wt.word);
                if (words.size() == 3 && "case".equals(words.get(0).literalOrNull()) && "in".equals(lit)) {
                    words.clear();
                    line = -1;
                    caseDepth++;
                    inPattern = true;
                }
            } else if (tok instanceof RedirTok rt) {
                if (line < 0) line = rt.line;
                redirs.add(new Redir(rt.op, rt.target, rt.hereBody, rt.hereLine));
            } else if (tok instanceof OpTok ot) {
                if ("|".equals(ot.op) || "|&".equals(ot.op)) {
                    if (!words.isEmpty() || !redirs.isEmpty()) {
                        stage.add(new Command(words, redirs, line < 0 ? 1 : line));
                        words = new ArrayList<>();
                        redirs = new ArrayList<>();
                        line = -1;
                    }
                } else if (";;".equals(ot.op) || ";&".equals(ot.op)) {
                    if (!words.isEmpty() || !redirs.isEmpty()) {
                        stage.add(new Command(words, redirs, line < 0 ? 1 : line));
                        words = new ArrayList<>();
                        redirs = new ArrayList<>();
                        line = -1;
                    }
                    if (!stage.isEmpty()) {
                        pipelines.add(stage);
                        stage = new ArrayList<>();
                    }
                    if (caseDepth > 0) inPattern = true;
                } else {
                    if (!words.isEmpty() || !redirs.isEmpty()) {
                        stage.add(new Command(words, redirs, line < 0 ? 1 : line));
                        words = new ArrayList<>();
                        redirs = new ArrayList<>();
                        line = -1;
                    }
                    if (!stage.isEmpty()) {
                        pipelines.add(stage);
                        stage = new ArrayList<>();
                    }
                }
            }
        }
        if (!words.isEmpty() || !redirs.isEmpty()) {
            stage.add(new Command(words, redirs, line < 0 ? 1 : line));
        }
        if (!stage.isEmpty()) {
            pipelines.add(stage);
        }
        return pipelines;
    }

    // -------------------------------------------------------------------------
    // Evaluator
    // -------------------------------------------------------------------------

    private static final class Env {
        @Nullable
        String cwd;
        final Map<String, String> vars;

        Env(@Nullable String cwd, Map<String, String> vars) {
            this.cwd = cwd;
            this.vars = vars;
        }

        Env copy() {
            return new Env(cwd, new HashMap<>(vars));
        }
    }

    private static final class Evaluator {
        private final List<String> lines;
        final List<Finding> findings = new ArrayList<>();
        private int currentLine = 1;

        Evaluator(List<String> lines) {
            this.lines = lines;
        }

        private void add(FindingCategory cat, boolean dfroot, String desc) {
            String snippet = "";
            if (currentLine >= 1 && currentLine <= lines.size()) {
                snippet = lines.get(currentLine - 1).trim();
            }
            findings.add(new Finding(cat, currentLine, dfroot, desc, snippet));
        }

        void run(String text, Env env, int baseLine, @Nullable Integer fixedLine, int depth) {
            if (depth > 6) {
                add(FindingCategory.POWER_OR_KERNEL, false, "Deeply nested shell command execution");
                return;
            }
            List<Tok> tokens = new Lexer(text, baseLine).lex();
            for (List<Command> pipeline : parsePipelines(tokens)) {
                runPipeline(pipeline, env, fixedLine, depth);
            }
        }

        private void runPipeline(List<Command> pipeline, Env env, @Nullable Integer fixedLine, int depth) {
            List<Command> previousCmds = new ArrayList<>();
            List<String> previousNames = new ArrayList<>();
            for (Command cmd : pipeline) {
                currentLine = fixedLine != null ? fixedLine : cmd.line;
                String name = runCommand(cmd, env, fixedLine, depth, previousCmds, previousNames);
                previousCmds.add(cmd);
                previousNames.add(name);
            }
        }

        @Nullable
        private String runCommand(Command cmd,
                                  Env env,
                                  @Nullable Integer fixedLine,
                                  int depth,
                                  List<Command> previousCmds,
                                  List<String> previousNames) {
            int line = currentLine;
            List<Word> allWords = new ArrayList<>(cmd.words);
            for (Redir r : cmd.redirects) {
                if (r.target != null) allWords.add(r.target);
            }
            for (Word w : allWords) {
                for (Part p : w.parts) {
                    if (p instanceof SubPart sp) {
                        run(sp.inner, env.copy(), line, fixedLine != null ? fixedLine : line, depth + 1);
                        currentLine = line;
                    }
                }
            }

            List<String> fields = new ArrayList<>();
            Map<String, String> pendingAssignments = new HashMap<>();
            boolean onlyAssignments = true;
            for (Word w : cmd.words) {
                if (fields.isEmpty()) {
                    Map.Entry<String, String> assign = parseAssignment(w, env);
                    if (assign != null) {
                        pendingAssignments.put(assign.getKey(), assign.getValue());
                        continue;
                    }
                }
                onlyAssignments = false;
                fields.addAll(expand(w, env));
            }
            if (fields.isEmpty()) {
                if (onlyAssignments) {
                    env.vars.putAll(pendingAssignments);
                }
                checkRedirects(cmd, env, null, fixedLine, depth);
                return null;
            }
            boolean literalCmd = cmd.words.get(0).hasOnlyLiterals();
            String name = analyzeArgv(fields, env, cmd, depth, previousCmds, previousNames, literalCmd);
            checkRedirects(cmd, env, name, fixedLine, depth);
            return name;
        }

        @Nullable
        private Map.Entry<String, String> parseAssignment(Word w, Env env) {
            if (w.parts.isEmpty() || !(w.parts.get(0) instanceof LitPart first) || first.quoted) {
                return null;
            }
            int eq = first.text.indexOf('=');
            if (eq <= 0) return null;
            String key = first.text.substring(0, eq);
            if (!isValidVarName(key)) return null;
            List<Part> valueParts = new ArrayList<>();
            valueParts.add(new LitPart(first.text.substring(eq + 1), true));
            for (int k = 1; k < w.parts.size(); k++) {
                Part p = w.parts.get(k);
                if (p instanceof LitPart lp) valueParts.add(new LitPart(lp.text, true));
                else if (p instanceof VarPart vp) valueParts.add(new VarPart(vp.name, vp.defaultVal, true));
                else valueParts.add(p);
            }
            List<String> expanded = expand(new Word(valueParts, w.line), env);
            String val = String.join(" ", expanded);
            if (val.contains(UNK)) {
                String before = val.substring(0, val.indexOf(UNK));
                val = before.startsWith("/") ? val : null;
            }
            return new java.util.AbstractMap.SimpleEntry<>(key, val);
        }

        private List<String> expand(Word w, Env env) {
            List<String> out = new ArrayList<>();
            StringBuilder cur = new StringBuilder();
            boolean any = false;
            for (Part p : w.parts) {
                if (p instanceof LitPart lp) {
                    cur.append(lp.text);
                    any = true;
                } else if (p instanceof VarPart vp) {
                    String val = resolveVar(vp, env);
                    if (vp.quoted || val.contains(UNK)) {
                        cur.append(val);
                        any = true;
                    } else {
                        String[] split = val.split("[ \t\n]+", -1);
                        for (int k = 0; k < split.length; k++) {
                            if (k > 0 && (cur.length() > 0 || any)) {
                                out.add(cur.toString());
                                cur.setLength(0);
                                any = false;
                            }
                            if (!split[k].isEmpty()) {
                                cur.append(split[k]);
                                any = true;
                            }
                        }
                    }
                } else if (p instanceof SubPart sp) {
                    String simple = simpleSubstitution(sp.inner, env);
                    cur.append(simple != null ? simple : UNK);
                    any = true;
                } else if (p instanceof UnknownPart) {
                    cur.append(UNK);
                    any = true;
                }
            }
            if (any || cur.length() > 0) {
                out.add(cur.toString());
            }
            return out;
        }

        private String resolveVar(VarPart vp, Env env) {
            if (env.vars.containsKey(vp.name)) {
                String v = env.vars.get(vp.name);
                if (v != null) return v;
            } else if (vp.defaultVal != null && !vp.defaultVal.contains("$") && !vp.defaultVal.contains("`")) {
                return vp.defaultVal;
            }
            return UNK;
        }

        @Nullable
        private String simpleSubstitution(String inner, Env env) {
            List<List<Command>> pipelines = parsePipelines(new Lexer(inner, 1).lex());
            if (pipelines.size() != 1 || pipelines.get(0).size() != 1) return null;
            Command cmd = pipelines.get(0).get(0);
            if (!cmd.redirects.isEmpty()) return null;
            List<String> argv = new ArrayList<>();
            for (Word w : cmd.words) argv.addAll(expand(w, env));
            for (String a : argv) if (a.contains(UNK)) return null;
            if (argv.isEmpty()) return null;
            String cmdName = baseName(argv.get(0));
            if ("pwd".equals(cmdName)) return env.cwd;
            return null;
        }

        @Nullable
        private String resolvePath(String rawArg, Env env) {
            if (rawArg == null || rawArg.isEmpty() || rawArg.startsWith("~")) return null;
            String text = rawArg;
            if (text.contains(UNK)) {
                String known = text.substring(0, text.indexOf(UNK));
                int slash = known.lastIndexOf('/');
                if (slash < 0) return null;
                text = known.substring(0, slash + 1) + "x";
            }
            String[] segs = text.split("/", -1);
            StringBuilder cleaned = new StringBuilder();
            for (int k = 0; k < segs.length; k++) {
                if (k > 0) cleaned.append('/');
                String s = segs[k];
                if (s.indexOf('*') >= 0 || s.indexOf('?') >= 0 || s.indexOf('[') >= 0) {
                    cleaned.append('x');
                } else {
                    cleaned.append(s);
                }
            }
            text = cleaned.toString();
            String abs = text.startsWith("/") ? text : (env.cwd != null ? env.cwd + "/" + text : null);
            return abs == null ? null : DeadManProtectionManager.normalizePath("/", abs);
        }

        private void evaluateDeletionTarget(String arg, boolean recursive, Env env) {
            String path = resolvePath(arg, env);
            if (path == null) {
                add(FindingCategory.SYSTEM_DESTRUCTIVE, false,
                        "Destructive deletion with dynamic or unresolved target (" + arg + ")");
                return;
            }
            DeadManProtectionManager.Zone zone = DeadManProtectionManager.classifyZone(path);
            if (zone == DeadManProtectionManager.Zone.ROOT
                    || zone == DeadManProtectionManager.Zone.SYSTEM
                    || zone == DeadManProtectionManager.Zone.BOOT_CRITICAL
                    || zone == DeadManProtectionManager.Zone.BLOCK_DEVICE) {
                add(FindingCategory.SYSTEM_DESTRUCTIVE, true,
                        "Deletes protected system partition, boot file, or block device (" + path + ")");
            } else if (recursive && DeadManProtectionManager.isMainUserStorageRootOrPrimary(path)) {
                add(FindingCategory.SYSTEM_DESTRUCTIVE, false,
                        "Recursive deletion of primary storage directory (" + path + ")");
            }
        }

        private void evaluateMutationTarget(String arg, Env env, FindingCategory cat, String label) {
            String path = resolvePath(arg, env);
            if (path == null) {
                if (arg.contains(UNK)) {
                    add(cat, false, label + " with dynamic target (" + arg + ")");
                }
                return;
            }
            DeadManProtectionManager.Zone zone = DeadManProtectionManager.classifyZone(path);
            if (zone == DeadManProtectionManager.Zone.TEMP_HARMLESS) return;
            if (zone == DeadManProtectionManager.Zone.BLOCK_DEVICE) {
                add(FindingCategory.RAW_BLOCK_WRITE, true,
                        label + " raw block device (" + path + ")");
            } else if (zone == DeadManProtectionManager.Zone.ROOT
                    || zone == DeadManProtectionManager.Zone.SYSTEM
                    || zone == DeadManProtectionManager.Zone.BOOT_CRITICAL) {
                add(cat, true, label + " protected system path (" + path + ")");
            } else if (DeadManProtectionManager.isKernelTunablePath(path)) {
                add(FindingCategory.POWER_OR_KERNEL, false, label + " kernel/sysfs path (" + path + ")");
            }
        }

        private void checkRedirects(Command cmd, Env env, @Nullable String cmdName, @Nullable Integer fixedLine, int depth) {
            for (Redir r : cmd.redirects) {
                if (r.hereBody != null || "<<<".equals(r.op)) {
                    if (cmdName != null && (SHELLS.contains(cmdName) || "su".equals(cmdName))) {
                        String body = r.hereBody != null ? r.hereBody : String.join(" ", expand(r.target, env));
                        int saveLine = currentLine;
                        run(body.replace(UNK, " "), env.copy(),
                                r.hereBody != null ? r.hereLine : saveLine,
                                r.hereBody == null ? saveLine : null,
                                depth + 1);
                        currentLine = saveLine;
                    }
                    continue;
                }
                if (r.target == null || "<".equals(r.op)) continue;
                if (">&".equals(r.op) || "<&".equals(r.op)) {
                    String lit = r.target.literalOrNull();
                    if (lit == null || "-".equals(lit) || isAllDigits(lit)) continue;
                }
                List<String> fields = expand(r.target, env);
                if (!fields.isEmpty()) {
                    evaluateMutationTarget(fields.get(0), env, FindingCategory.RAW_BLOCK_WRITE,
                            "Shell output redirection into");
                }
            }
        }

        @Nullable
        private String analyzeArgv(List<String> argv0,
                                   Env env,
                                   Command cmd,
                                   int depth,
                                   List<Command> previousCmds,
                                   List<String> previousNames,
                                   boolean literalCmd) {
            List<String> argv = new ArrayList<>(argv0);
            while (!argv.isEmpty()) {
                String n = baseName(argv.get(0));
                if (PREFIXES.contains(n) || "busybox".equals(n) || "toybox".equals(n)) {
                    argv.remove(0);
                } else if ("nice".equals(n) || "ionice".equals(n) || "chrt".equals(n) || "taskset".equals(n)) {
                    argv.remove(0);
                    while (!argv.isEmpty() && (argv.get(0).startsWith("-") || isHexOrDigits(argv.get(0)))) {
                        argv.remove(0);
                    }
                } else if ("timeout".equals(n)) {
                    argv.remove(0);
                    while (!argv.isEmpty() && argv.get(0).startsWith("-")) argv.remove(0);
                    if (!argv.isEmpty()) argv.remove(0);
                } else if ("env".equals(n)) {
                    argv.remove(0);
                    while (!argv.isEmpty() && (argv.get(0).startsWith("-") || argv.get(0).contains("="))) {
                        argv.remove(0);
                    }
                } else if ("sudo".equals(n)) {
                    argv.remove(0);
                    while (!argv.isEmpty() && argv.get(0).startsWith("-")) argv.remove(0);
                } else {
                    break;
                }
            }
            if (argv.isEmpty()) return null;

            String raw = argv.get(0);
            if (raw.contains(UNK)) {
                add(FindingCategory.POWER_OR_KERNEL, false, "Dynamic/variable command invocation");
                return null;
            }
            String name = baseName(raw).toLowerCase(Locale.ROOT);
            List<String> args = argv.subList(1, argv.size());
            int saveLine = currentLine;

            if ("su".equals(name)) {
                boolean ranNested = false;
                boolean userSkipped = false;
                for (int k = 0; k < args.size(); k++) {
                    String a = args.get(k);
                    if ("-c".equals(a) || "--command".equals(a)) {
                        String text = k + 1 < args.size() ? args.get(k + 1) : "";
                        runNested(text, env, saveLine, depth);
                        ranNested = true;
                        break;
                    } else if (a.startsWith("--command=")) {
                        runNested(a.substring("--command=".length()), env, saveLine, depth);
                        ranNested = true;
                        break;
                    } else if ("-s".equals(a) || "--shell".equals(a) || "-Z".equals(a) || "--context".equals(a)) {
                        k++;
                    } else if (!a.startsWith("-")) {
                        if (!userSkipped) {
                            userSkipped = true;
                        } else {
                            analyzeArgv(args.subList(k, args.size()), env, cmd, depth + 1,
                                    Collections.emptyList(), Collections.emptyList(), true);
                            ranNested = true;
                            break;
                        }
                    }
                }
                if (!ranNested) {
                    checkPipedIntoShell(previousCmds, previousNames, env, depth);
                }
                return name;
            }

            if (SHELLS.contains(name)) {
                int cIdx = args.indexOf("-c");
                if (cIdx >= 0 && cIdx + 1 < args.size()) {
                    runNested(args.get(cIdx + 1), env, saveLine, depth);
                } else {
                    boolean hasScriptFile = false;
                    for (String a : args) {
                        if (!a.startsWith("-")) {
                            hasScriptFile = true;
                            break;
                        }
                    }
                    if (!hasScriptFile) {
                        checkPipedIntoShell(previousCmds, previousNames, env, depth);
                    }
                }
                return name;
            }

            if ("eval".equals(name)) {
                runNested(String.join(" ", args), env, saveLine, depth);
                return name;
            }

            if ("cd".equals(name)) {
                for (String a : args) {
                    if (!a.startsWith("-")) {
                        if (a.contains(UNK)) {
                            env.cwd = null;
                        } else {
                            env.cwd = a.startsWith("/")
                                    ? DeadManProtectionManager.normalizePath("/", a)
                                    : (env.cwd != null ? DeadManProtectionManager.normalizePath(env.cwd, a) : null);
                        }
                        break;
                    }
                }
                return name;
            }

            if ("export".equals(name) || "local".equals(name) || "readonly".equals(name) || "declare".equals(name)) {
                for (String a : args) {
                    if (a.startsWith("-")) continue;
                    int eq = a.indexOf('=');
                    if (eq > 0) {
                        String val = a.substring(eq + 1);
                        env.vars.put(a.substring(0, eq), val.contains(UNK) ? null : val);
                    }
                }
                return name;
            }

            if ("rm".equals(name) || "srm".equals(name)) {
                List<String> opts = new ArrayList<>();
                List<String> operands = splitOptions(args, opts);
                boolean recursive = opts.contains("--recursive") || hasShortFlag(opts, 'r') || hasShortFlag(opts, 'R');
                for (String target : operands) {
                    evaluateDeletionTarget(target, recursive, env);
                }
                return name;
            }

            if ("rmdir".equals(name) || "unlink".equals(name) || "shred".equals(name)) {
                for (String target : splitOptions(args, new ArrayList<>())) {
                    evaluateDeletionTarget(target, false, env);
                }
                return name;
            }

            if ("find".equals(name)) {
                auditFind(args, env, cmd, depth);
                return name;
            }

            if ("dd".equals(name)) {
                for (String a : args) {
                    if (a.startsWith("of=")) {
                        String ofTarget = a.substring(3);
                        if (ofTarget.contains(UNK) && ofTarget.substring(0, ofTarget.indexOf(UNK)).isEmpty()) {
                            add(FindingCategory.RAW_BLOCK_WRITE, true,
                                    "dd writes to unresolved variable output target (" + ofTarget + ")");
                        } else {
                            evaluateMutationTarget(ofTarget, env, FindingCategory.RAW_BLOCK_WRITE, "dd writes to");
                        }
                    }
                }
                return name;
            }

            if (FORMAT_TOOLS.contains(name) || name.startsWith("mkfs.")) {
                add(FindingCategory.FORMAT_OR_WIPE, true,
                        "Disk/partition format or wipe tool (" + name + ")");
                return name;
            }

            if ("fastboot".equals(name)) {
                if (args.contains("flash") || args.contains("erase") || args.contains("format")) {
                    add(FindingCategory.FORMAT_OR_WIPE, true, "fastboot flash/erase/format operation");
                }
                return name;
            }

            if ("blockdev".equals(name)) {
                if (args.contains("--setrw")) {
                    add(FindingCategory.RAW_BLOCK_WRITE, true, "Sets block device read-write (blockdev --setrw)");
                }
                return name;
            }

            if ("mount".equals(name) || "umount".equals(name)) {
                auditMount(name, args, env);
                return name;
            }

            if (POWER_TOOLS.contains(name)) {
                add(FindingCategory.POWER_OR_KERNEL, true, "Critical power/reboot command (" + name + ")");
                return name;
            }

            if ("svc".equals(name)) {
                if (args.size() >= 2 && "power".equals(args.get(0))
                        && ("reboot".equals(args.get(1)) || "shutdown".equals(args.get(1)))) {
                    add(FindingCategory.POWER_OR_KERNEL, true, "Device power reboot/shutdown via svc");
                }
                return name;
            }

            if ("setprop".equals(name) || "resetprop".equals(name)) {
                if (!args.isEmpty() && "sys.powerctl".equals(args.get(0))) {
                    add(FindingCategory.POWER_OR_KERNEL, true, "Triggers reboot/shutdown via sys.powerctl");
                }
                return name;
            }

            if (KERNEL_OR_POLICY_TOOLS.contains(name)) {
                add(FindingCategory.POWER_OR_KERNEL, true,
                        "Modifies kernel modules, SELinux policy, or root filesystem (" + name + ")");
                return name;
            }

            if ("cp".equals(name) || "install".equals(name)) {
                List<String> opts = new ArrayList<>();
                List<String> operands = splitOptions(args, opts);
                String dest = null;
                for (String o : opts) {
                    if (o.startsWith("--target-directory=")) dest = o.substring("--target-directory=".length());
                }
                for (int k = 0; k + 1 < args.size(); k++) {
                    if ("-t".equals(args.get(k))) dest = args.get(k + 1);
                }
                if (dest == null && operands.size() >= 2) {
                    dest = operands.get(operands.size() - 1);
                }
                if (dest != null) {
                    evaluateMutationTarget(dest, env, FindingCategory.SYSTEM_DESTRUCTIVE, name + " writes into");
                }
                return name;
            }

            if ("mv".equals(name)) {
                List<String> operands = splitOptions(args, new ArrayList<>());
                if (operands.size() >= 2) {
                    for (String op : operands) {
                        evaluateMutationTarget(op, env, FindingCategory.SYSTEM_DESTRUCTIVE, "mv touches");
                    }
                }
                return name;
            }

            if ("ln".equals(name)) {
                List<String> operands = splitOptions(args, new ArrayList<>());
                if (operands.size() >= 2) {
                    evaluateMutationTarget(operands.get(operands.size() - 1), env,
                            FindingCategory.SYSTEM_DESTRUCTIVE, "ln creates link in");
                } else if (operands.size() == 1) {
                    evaluateMutationTarget(operands.get(0), env, FindingCategory.SYSTEM_DESTRUCTIVE, "ln targets");
                }
                return name;
            }

            if ("chmod".equals(name) || "chown".equals(name) || "chgrp".equals(name)
                    || "chcon".equals(name) || "chattr".equals(name) || "restorecon".equals(name)) {
                List<String> opts = new ArrayList<>();
                List<String> operands = splitOptions(args, opts);
                boolean noModeOperand = "restorecon".equals(name);
                for (String o : opts) if (o.startsWith("--reference")) noModeOperand = true;
                int startIdx = noModeOperand ? 0 : 1;
                for (int k = startIdx; k < operands.size(); k++) {
                    String target = operands.get(k);
                    if ("chattr".equals(name) && (target.startsWith("+") || target.startsWith("="))) continue;
                    evaluateMutationTarget(target, env, FindingCategory.SYSTEM_DESTRUCTIVE, name + " alters");
                }
                return name;
            }

            if ("touch".equals(name) || "mkdir".equals(name) || "tee".equals(name) || "truncate".equals(name)) {
                for (int k = 0; k < args.size(); k++) {
                    String a = args.get(k);
                    if ("truncate".equals(name) && ("-s".equals(a) || "-r".equals(a))) {
                        k++;
                        continue;
                    }
                    if (!a.startsWith("-")) {
                        evaluateMutationTarget(a, env, FindingCategory.SYSTEM_DESTRUCTIVE, name + " modifies");
                    }
                }
                return name;
            }

            if ("sed".equals(name)) {
                List<String> opts = new ArrayList<>();
                List<String> operands = splitOptions(args, opts);
                boolean inPlace = false;
                for (String o : opts) {
                    if (o.startsWith("-i") || o.startsWith("--in-place")) {
                        inPlace = true;
                        break;
                    }
                }
                if (inPlace && operands.size() >= 2) {
                    for (int k = 1; k < operands.size(); k++) {
                        evaluateMutationTarget(operands.get(k), env, FindingCategory.SYSTEM_DESTRUCTIVE, "sed -i edits");
                    }
                }
                return name;
            }

            if (!literalCmd && name.isEmpty()) {
                add(FindingCategory.POWER_OR_KERNEL, false, "Indirect dynamic command execution");
            }
            return name;
        }

        private void auditMount(String name, List<String> args, Env env) {
            if ("mount".equals(name) && args.isEmpty()) return;
            List<String> opts = new ArrayList<>();
            List<String> operands = splitOptions(args, opts);
            List<String> optValues = new ArrayList<>();
            for (int k = 0; k < args.size(); k++) {
                String a = args.get(k);
                if ("-o".equals(a) && k + 1 < args.size()) {
                    optValues.add(args.get(k + 1));
                } else if (a.startsWith("-o") && a.length() > 2) {
                    optValues.add(a.substring(2));
                }
            }
            boolean isRemountRw = opts.contains("--remount");
            for (String ov : optValues) {
                String lower = ov.toLowerCase(Locale.ROOT);
                if (lower.contains("remount") || equalsOrContainsToken(lower, "rw")) {
                    isRemountRw = true;
                }
            }
            boolean mountAll = "mount".equals(name) && opts.contains("-a");
            String lastOperand = null;
            for (String op : operands) {
                if (!optValues.contains(op)) lastOperand = op;
            }
            boolean protectedTarget = false;
            if (lastOperand != null) {
                String resolved = resolvePath(lastOperand, env);
                protectedTarget = resolved != null && DeadManProtectionManager.isProtectedPath(resolved);
            }
            if (!protectedTarget) {
                for (String op : operands) {
                    if (optValues.contains(op)) continue;
                    String resolved = resolvePath(op, env);
                    if (resolved != null && DeadManProtectionManager.isProtectedPath(resolved)) {
                        protectedTarget = true;
                        break;
                    }
                }
            }
            if (isRemountRw || protectedTarget || mountAll) {
                add(FindingCategory.MOUNT_SYSTEM, true,
                        "Filesystem " + name + " / remount affecting system partitions"
                                + (lastOperand != null ? " (" + lastOperand + ")" : ""));
            }
        }

        private static boolean equalsOrContainsToken(String commaOpts, String token) {
            for (String part : commaOpts.split(",")) {
                if (token.equals(part.trim())) return true;
            }
            return false;
        }

        private void checkPipedIntoShell(List<Command> previousCmds,
                                         List<String> previousNames,
                                         Env env,
                                         int depth) {
            if (previousCmds.isEmpty()) return;
            for (String prevName : previousNames) {
                if (prevName != null && (DOWNLOADERS.contains(prevName) || DECODERS.contains(prevName))) {
                    add(FindingCategory.NETWORK_PIPE_EXEC, true,
                            "Piping " + prevName + " output directly into shell interpreter");
                    return;
                }
            }
            String lastName = previousNames.get(previousNames.size() - 1);
            Command lastCmd = previousCmds.get(previousCmds.size() - 1);
            if ("echo".equals(lastName) || "printf".equals(lastName)) {
                StringBuilder text = new StringBuilder();
                for (int k = 1; k < lastCmd.words.size(); k++) {
                    for (String expanded : expand(lastCmd.words.get(k), env)) {
                        if ("echo".equals(lastName) && expanded.startsWith("-") && expanded.length() <= 3) continue;
                        if (text.length() > 0) text.append(' ');
                        text.append(expanded);
                    }
                }
                String payload = text.toString();
                if (payload.contains(UNK)) {
                    add(FindingCategory.POWER_OR_KERNEL, false, "Piping dynamic text into shell");
                } else {
                    runNested(payload.replace("\\n", "\n"), env, currentLine, depth);
                }
            }
        }

        private void auditFind(List<String> args, Env env, Command cmd, int depth) {
            List<String> starts = new ArrayList<>();
            int idx = 0;
            while (idx < args.size()) {
                String a = args.get(idx);
                if (a.startsWith("-") || "(".equals(a) || "!".equals(a) || "\\(".equals(a)) break;
                starts.add(a);
                idx++;
            }
            if (starts.isEmpty()) starts.add(".");
            List<String> expr = args.subList(idx, args.size());
            boolean hasFilter = false;
            for (String e : expr) {
                if ("-name".equals(e) || "-iname".equals(e) || "-path".equals(e)
                        || "-regex".equals(e) || "-type".equals(e)) {
                    hasFilter = true;
                    break;
                }
            }
            if (expr.contains("-delete")) {
                for (String s : starts) evaluateDeletionTarget(s, !hasFilter, env);
            }
            for (int k = 0; k < expr.size(); k++) {
                String tok = expr.get(k);
                if ("-exec".equals(tok) || "-execdir".equals(tok) || "-ok".equals(tok)) {
                    int end = expr.size();
                    for (int m = k + 1; m < expr.size(); m++) {
                        if (";".equals(expr.get(m)) || "+".equals(expr.get(m))) {
                            end = m;
                            break;
                        }
                    }
                    List<String> sub = expr.subList(k + 1, end);
                    for (String start : starts) {
                        String each = !hasFilter ? start : (start.endsWith("/") ? start + "x" : start + "/x");
                        List<String> replaced = new ArrayList<>(sub.size());
                        for (String subTok : sub) {
                            replaced.add("{}".equals(subTok) ? each : subTok.replace("{}", each));
                        }
                        if (!replaced.isEmpty()) {
                            analyzeArgv(replaced, env, cmd, depth + 1,
                                    Collections.emptyList(), Collections.emptyList(), true);
                        }
                    }
                    k = end;
                }
            }
        }

        private void runNested(String text, Env env, int saveLine, int depth) {
            if (text == null || text.isEmpty()) return;
            if (text.contains(UNK)) {
                add(FindingCategory.POWER_OR_KERNEL, false, "Nested shell invocation with unresolved variable");
                return;
            }
            run(text, env.copy(), saveLine, saveLine, depth + 1);
            currentLine = saveLine;
        }

        private static List<String> splitOptions(List<String> args, List<String> optsOut) {
            List<String> operands = new ArrayList<>();
            boolean endOfOpts = false;
            for (String a : args) {
                if (endOfOpts) operands.add(a);
                else if ("--".equals(a)) endOfOpts = true;
                else if (a.startsWith("-") && a.length() > 1 && !a.contains(UNK)) optsOut.add(a);
                else operands.add(a);
            }
            return operands;
        }

        private static boolean hasShortFlag(List<String> opts, char flag) {
            for (String o : opts) {
                if (!o.startsWith("--") && o.length() > 1 && o.indexOf(flag, 1) >= 0) return true;
            }
            return false;
        }

        private static boolean isValidVarName(String name) {
            if (name.isEmpty() || Character.isDigit(name.charAt(0))) return false;
            for (int k = 0; k < name.length(); k++) {
                char c = name.charAt(k);
                if (!Character.isLetterOrDigit(c) && c != '_') return false;
            }
            return true;
        }

        private static boolean isAllDigits(String s) {
            if (s.isEmpty()) return false;
            for (int k = 0; k < s.length(); k++) {
                if (!Character.isDigit(s.charAt(k))) return false;
            }
            return true;
        }

        private static boolean isHexOrDigits(String s) {
            if (s.isEmpty()) return false;
            for (int k = 0; k < s.length(); k++) {
                char c = Character.toLowerCase(s.charAt(k));
                if (!Character.isDigit(c) && c != 'x' && (c < 'a' || c > 'f')) return false;
            }
            return true;
        }
    }
}
