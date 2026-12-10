/**
 * Result validation: ajv against schema/result.schema.json plus the
 * conditional rule (a failed verdict must carry its counterexample),
 * which the schema cannot express in a form the code generators support.
 * Mirrors fva_schema::validate in Rust; both are tested with the same
 * goldens (ADR-0003).
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";

const ajv = new Ajv2020({ allErrors: true, strict: false });

const schemaPath = fileURLToPath(
  new URL("../../../schema/result.schema.json", import.meta.url),
);
export const schema = JSON.parse(readFileSync(schemaPath, "utf-8"));

const validateSchema = ajv.compile(schema);

/** Returns null when valid, else the list of problems. */
export function validateResult(value: unknown): string[] | null {
  const problems: string[] = [];
  if (!validateSchema(value)) {
    for (const e of validateSchema.errors ?? []) {
      problems.push(`${e.instancePath || "/"} ${e.message}`);
    }
  }
  const v = value as { verdict?: string; counterexample?: unknown };
  if (v?.verdict === "failed" && v.counterexample === undefined) {
    problems.push("verdict 'failed' requires a counterexample");
  }
  return problems.length ? problems : null;
}
