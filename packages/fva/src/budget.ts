/**
 * Budgets made visible (design-spec.md section 5): compute time and model
 * spend per run are capped; the agent stops and asks before exceeding.
 * Exceeding a budget is never a silent pass — it is a hard stop recorded
 * in the ledger.
 */
import { Ledger } from "./ledger.js";
import { BudgetConfig } from "./config.js";

export class BudgetExceeded extends Error {
  constructor(what: string) {
    super(`budget exceeded: ${what}`);
    this.name = "BudgetExceeded";
  }
}

export class Budget {
  constructor(
    private ledger: Ledger,
    private cfg: BudgetConfig,
    private startedAt: number = Date.now(),
  ) {}

  private elapsed(): number {
    return (Date.now() - this.startedAt) / 1000 + this.ledger.spend.elapsedSecs;
  }

  /** Call before every model call and every long prover run. */
  check(): void {
    if (this.ledger.spend.modelCalls >= this.cfg.maxModelCalls) {
      throw new BudgetExceeded(
        `model calls ${this.ledger.spend.modelCalls} >= ${this.cfg.maxModelCalls}`,
      );
    }
    if (this.elapsed() >= this.cfg.maxTimeSecs) {
      throw new BudgetExceeded(
        `time ${Math.round(this.elapsed())}s >= ${this.cfg.maxTimeSecs}s`,
      );
    }
  }

  /** Record one model call (the harness counts calls, not tokens: the
   *  endpoint is any OpenAI-compatible server and token accounting differs). */
  recordModelCall(): void {
    this.ledger.recordSpend(1, 0);
  }

  /** Snapshot for the status view. */
  summary(): { calls: number; maxCalls: number; elapsedSecs: number; maxTimeSecs: number } {
    return {
      calls: this.ledger.spend.modelCalls,
      maxCalls: this.cfg.maxModelCalls,
      elapsedSecs: Math.round(this.elapsed()),
      maxTimeSecs: this.cfg.maxTimeSecs,
    };
  }
}
