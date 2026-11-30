import { MarkdownHtml } from "../activity";
import { useLocale, useT } from "../i18n";
import type { NotebookCell, NotebookOutput } from "./api";
import styles from "./Flows.module.css";
import { inspectPng } from "./png";

/**
 * Markdown cells sit under the page's "Notebook" heading (h2), so their headings start
 * at h3 and the page keeps one h1 and no skipped levels. Only tag names change; the
 * HTML is sanitized afterwards by `MarkdownHtml` as always.
 */
export function demoteHeadings(html: string): string {
  return html.replace(/<(\/?)h([1-6])(?=[\s>/])/gi, (_match, slash: string, level: string) => {
    return `<${slash}h${String(Math.min(Number(level) + 2, 6))}`;
  });
}

function Output({ output }: { output: NotebookOutput }) {
  const t = useT();
  const locale = useLocale();
  const text = output.text ?? "";
  if (output.kind === "image") {
    const png = inspectPng(output.imagePngBase64);
    const kb = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
    return (
      <div className={styles.output}>
        {png === undefined ? (
          <p className={styles.warningText}>{t("flows.notebook.imageInvalid")}</p>
        ) : (
          <p className={styles.imageOutput}>
            {t("flows.notebook.image", {
              width: png.width,
              height: png.height,
              size: kb.format(png.bytes / 1024),
            })}
          </p>
        )}
        {text !== "" ? <pre className={styles.pre}>{text}</pre> : null}
      </div>
    );
  }
  return (
    <div className={styles.output}>
      <pre className={`${styles.pre} ${output.kind === "error" ? styles.errorOutput : ""}`}>
        {output.kind === "error" ? `${t("flows.notebook.error")}\n${text}` : text}
      </pre>
    </div>
  );
}

function Cell({ cell }: { cell: NotebookCell }) {
  const t = useT();
  const outputs = cell.outputs ?? [];
  return (
    <li className={styles.cell}>
      <p className={styles.cellLabel}>
        {t(`flows.notebook.cell.${cell.cellType}`, { index: cell.index })}
      </p>
      {cell.cellType === "markdown" ? (
        <MarkdownHtml html={demoteHeadings(cell.html ?? "")} fallbackText={cell.source} />
      ) : (
        <pre className={`${styles.pre} ${styles.code}`}>
          <code>{cell.source}</code>
        </pre>
      )}
      {outputs.length > 0 ? (
        <div className={styles.outputs}>
          <p className={styles.muted}>{t("flows.notebook.outputs")}</p>
          {outputs.map((output, index) => (
            <Output key={index} output={output} />
          ))}
        </div>
      ) : null}
    </li>
  );
}

/**
 * A committed notebook, read-only (ADR 0011, NFR-11). Nothing here executes:
 * - markdown cells: the server's sanitized `html`, sanitized again by `MarkdownHtml`
 *   (DOMPurify, the activity feed's allowlist: no img, svg, script, style, handlers);
 * - code and raw cells: the source as preformatted text, escaped by React;
 * - outputs: text as text; images only if they are real PNGs, and even then described
 *   as text, because the strict CSP (`img-src 'self'`) forbids `data:` and `blob:` URLs.
 */
export function Notebook({ cells }: { cells: readonly NotebookCell[] }) {
  const t = useT();
  if (cells.length === 0) return <p className={styles.muted}>{t("flows.notebook.empty")}</p>;
  return (
    <ol className={styles.cells}>
      {cells.map((cell) => (
        <Cell key={cell.index} cell={cell} />
      ))}
    </ol>
  );
}
