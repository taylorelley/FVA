/**
 * FVA VS Code extension (design-spec.md §4.2): gutter marks per
 * function and per obligation, hover showing the spec's status, prover
 * and assumptions, and "Why did this fail?" opening triage.
 *
 * The extension only READS the ledger and assessment artefacts; it never
 * changes source, specs or assumptions (approval defaults to No, and the
 * CLI is where decisions happen).
 */
import * as vscode from "vscode";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { gutterFor, hoverFor, triageEntries, type LedgerObligation } from "./viewmodel.js";

interface LedgerState {
  obligations?: Record<string, LedgerObligation>;
}

function readLedger(root: string): LedgerState {
  const p = join(root, ".fva", "ledger", "state.json");
  try {
    return existsSync(p) ? JSON.parse(readFileSync(p, "utf-8")) : {};
  } catch {
    return {};
  }
}

function workspaceRoot(): string {
  const cfg = vscode.workspace.getConfiguration("fva").get<string>("root") ?? "";
  if (cfg) return cfg;
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? process.cwd();
}

export function activate(context: vscode.ExtensionContext): void {
  const root = workspaceRoot();
  let ledger = readLedger(root);

  // Gutter marks: every [REQ-ID] citation in a source file gets the
  // status icon AND the status text on hover — never colour alone.
  const decoration = vscode.window.createTextEditorDecorationType({
    gutterIconPath: undefined,
    after: {
      margin: "0 0 0 8pt",
      fontStyle: "italic",
    },
  });

  const citeRe = /\[([A-Z]{2,}-[0-9]+[a-z]?)\]/g;

  const refreshDecorations = (editor: vscode.TextEditor | undefined): void => {
    if (!editor || !vscode.workspace.workspaceFolders) return;
    const doc = editor.document;
    if (!doc.isUntitled && doc.uri.scheme === "file" && /\.(rs|c|h)$/.test(doc.fileName)) {
      const text = doc.getText();
      const ranges: vscode.DecorationOptions[] = [];
      let m: RegExpExecArray | null;
      citeRe.lastIndex = 0;
      while ((m = citeRe.exec(text)) !== null) {
        const id = m[1];
        const ob = ledger.obligations?.[`req:${id}`] ?? ledger.obligations?.[id];
        const g = gutterFor(ob?.status ?? "pending");
        const pos = doc.positionAt(m.index);
        ranges.push({
          range: new vscode.Range(pos, doc.positionAt(m.index + m[0].length)),
          renderOptions: { after: { contentText: ` ${g.label}` } },
        });
      }
      editor.setDecorations(decoration, ranges);
    }
  };

  // Hover: status, prover, assumptions — from the ledger only.
  const hoverProvider = vscode.languages.registerHoverProvider(
    [{ language: "rust" }, { language: "c" }],
    {
      provideHover(doc, pos) {
        const line = doc.lineAt(pos.line).text;
        const m = line.match(citeRe);
        if (!m) return;
        const info = hoverFor(m[1], ledger.obligations ?? {});
        const md = new vscode.MarkdownString();
        md.appendMarkdown(`**${info.title}**\n\n`);
        if (info.prover) md.appendMarkdown(`Prover: ${info.prover}\n\n`);
        if (info.assumptions.length) md.appendMarkdown(`Assumptions: ${info.assumptions.join(", ")}\n\n`);
        if (info.detail) md.appendMarkdown(`${info.detail}\n\n`);
        md.appendMarkdown(`Decide in the CLI: \`fva status\`, \`fva triage\`.`);
        return new vscode.Hover(md);
      },
    },
  );

  // Status bar: the run's phase and spend, from the ledger.
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  const updateStatus = (): void => {
    const phase = (ledger as { phase?: string }).phase ?? "—";
    status.text = `$(shield) FVA: ${phase}`;
    status.tooltip = "FVA verification status (from the ledger; click to refresh)";
    status.command = "fva.refresh";
    status.show();
  };
  updateStatus();

  context.subscriptions.push(
    decoration,
    hoverProvider,
    status,
    vscode.window.onDidChangeActiveTextEditor((e) => refreshDecorations(e)),
    vscode.workspace.onDidSaveTextDocument((d) => {
      if (vscode.window.activeTextEditor?.document === d) refreshDecorations(vscode.window.activeTextEditor);
    }),
    vscode.commands.registerCommand("fva.refresh", () => {
      ledger = readLedger(workspaceRoot());
      updateStatus();
      refreshDecorations(vscode.window.activeTextEditor);
      vscode.window.setStatusBarMessage("FVA: ledger reloaded", 2000);
    }),
    vscode.commands.registerCommand("fva.triage", async () => {
      const entries = triageEntries(ledger.obligations ?? {});
      if (!entries.length) {
        vscode.window.showInformationMessage("No failed or blocked obligations in the ledger.");
        return;
      }
      const pick = await vscode.window.showQuickPick(
        entries.map((e) => ({ label: e.label, description: e.detail.slice(0, 120), id: e.id })),
        { placeHolder: "Why did this fail?" },
      );
      if (pick) {
        const entry = entries.find((e) => e.id === pick.id)!;
        const doc = await vscode.workspace.openTextDocument({
          content: `# Triage: ${entry.id}\n\nStatus: ${entry.label}\n\n${entry.detail}\n\nThe classification above is advice; only the prover decides what is proved.\n`,
          language: "markdown",
        });
        await vscode.window.showTextDocument(doc);
      }
    }),
  );

  if (vscode.window.activeTextEditor) refreshDecorations(vscode.window.activeTextEditor);
}

export function deactivate(): void {}
