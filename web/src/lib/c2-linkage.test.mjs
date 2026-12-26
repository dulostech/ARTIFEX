import assert from "node:assert/strict";
import test from "node:test";
import {
  C2_MAX_HINT_RUNES,
  c2AssetLabel,
  c2AssetPayload,
  c2AssetPoolForTask,
  c2AttachableFindings,
  c2CreateFindingPayload,
  c2FindingAssetMismatch,
  c2FindingsPayload,
  c2FootholdAssetMismatch,
  c2FootholdLabel,
  c2FootholdPayload,
  c2FootholdPoolForTask,
  c2LinkedFindings,
  c2LinkageWarnings,
  c2ValidateCreateFinding,
  c2ValidateHint,
  c2ValidateOrigin,
} from "./c2-linkage.ts";

test("c2ValidateHint mirrors server length and control-character rules", () => {
  assert.deepEqual(c2ValidateHint("  host-1  "), { ok: true, value: "host-1" });
  assert.deepEqual(c2ValidateHint(""), { ok: true, value: "" });
  assert.equal(c2ValidateHint("x".repeat(C2_MAX_HINT_RUNES)).ok, true);
  assert.deepEqual(c2ValidateHint("x".repeat(C2_MAX_HINT_RUNES + 1)), {
    ok: false,
    key: "c2.errHintTooLong",
  });
  assert.deepEqual(c2ValidateHint("bad\tname"), { ok: false, key: "c2.errHintControl" });
  assert.deepEqual(c2ValidateHint("bad\u007fname"), { ok: false, key: "c2.errHintControl" });
});

test("c2ValidateOrigin enforces rce/foothold linkage and allows manual unlinked", () => {
  const base = { foothold_id: null, finding_ids: [] };
  assert.deepEqual(c2ValidateOrigin("manual", base), { ok: true, origin: "manual" });
  assert.deepEqual(c2ValidateOrigin("rce", base), { ok: false, key: "c2.errOriginRceNeedsFinding" });
  assert.deepEqual(c2ValidateOrigin("rce", { ...base, finding_ids: [9] }), { ok: true, origin: "rce" });
  assert.deepEqual(c2ValidateOrigin("foothold", base), { ok: false, key: "c2.errOriginFootholdNeedsLink" });
  assert.deepEqual(c2ValidateOrigin("foothold", { ...base, foothold_id: 3 }), { ok: true, origin: "foothold" });
  assert.deepEqual(c2ValidateOrigin("unknown", base), { ok: false, key: "c2.errOriginInvalid" });
  assert.deepEqual(c2ValidateOrigin("bogus", base), { ok: false, key: "c2.errOriginInvalid" });
});

test("c2FootholdPoolForTask excludes footholds from another task", () => {
  const pool = [
    { id: 1, task_id: 5, asset_id: 10, label: "a" },
    { id: 2, task_id: 6, asset_id: null, label: "b" },
    { id: 3, task_id: 5, asset_id: null, label: "c" },
    { id: 4, task_id: 0, asset_id: null, label: "detached-wildcard" },
    { id: 0, task_id: 5, asset_id: null, label: "invalid" },
  ];
  assert.deepEqual(
    c2FootholdPoolForTask(pool, 5).map((f) => f.id),
    [1, 3, 4],
  );
  assert.deepEqual(
    c2AssetPoolForTask(
      [
        { id: 10, label: "ip", task_ids: [5] },
        { id: 11, label: "other-task", task_ids: [6] },
        { id: 12, label: "multi-task", task_ids: [5, 9] },
        { id: 0, label: "invalid", task_ids: [5] },
      ],
      5,
    ).map((a) => a.id),
    [10, 12],
  );
});

test("linkage option labels and linked/attachable finding derivation", () => {
  assert.equal(c2AssetLabel({ id: 10, label: "10.0.0.1", ip: "10.0.0.1", type: "ip" }), "10.0.0.1 (ip)");
  assert.equal(c2FootholdLabel({ id: 3, task_id: 5, asset_id: null, label: "fh-a", ip: "10.0.0.1" }), "#3 · fh-a · 10.0.0.1");
  const findings = [
    { id: 1, name: "A", asset_ids: [10] },
    { id: 2, name: "B", asset_ids: [11] },
    { id: 3, name: "C", asset_ids: [] },
  ];
  const linked = c2LinkedFindings({ finding_ids: [2, 3, 99] }, findings);
  assert.deepEqual(linked.map((f) => f.id), [2, 3, 99]);
  const attachable = c2AttachableFindings({ finding_ids: [2] }, findings);
  assert.deepEqual(attachable.map((f) => f.id), [1, 3]);
});

test("linkage warnings are derived and stay non-blocking", () => {
  const unlinked = {
    origin: "unknown",
    asset_id: null,
    foothold_id: null,
    finding_ids: [],
    pending_triage: true,
  };
  assert.deepEqual(c2LinkageWarnings(unlinked), ["c2.warnPendingTriage", "c2.warnUnlinkedAsset"]);
  assert.deepEqual(
    c2LinkageWarnings({ ...unlinked, origin: "rce", pending_triage: false, asset_id: 10 }),
    ["c2.warnOriginRceUnlinked"],
  );
  assert.deepEqual(
    c2LinkageWarnings({ ...unlinked, origin: "foothold", pending_triage: false, asset_id: 10 }),
    ["c2.warnOriginFootholdUnlinked"],
  );
  assert.deepEqual(
    c2LinkageWarnings({
      ...unlinked,
      origin: "foothold",
      pending_triage: false,
      asset_id: null,
      foothold_id: 3,
    }),
    ["c2.warnUnlinkedAsset", "c2.warnOriginFootholdNoAsset"],
  );
  assert.deepEqual(
    c2LinkageWarnings({
      origin: "manual",
      asset_id: 10,
      foothold_id: null,
      finding_ids: [],
      pending_triage: false,
    }),
    [],
  );
});

test("asset/foothold/finding mismatch detection is a warning only", () => {
  const footholds = [
    { id: 1, task_id: 5, asset_id: 10, label: "a" },
    { id: 2, task_id: 5, asset_id: 11, label: "b" },
    { id: 3, task_id: 5, asset_id: null, label: "c" },
  ];
  assert.equal(c2FootholdAssetMismatch({ asset_id: 10, foothold_id: 1 }, footholds), false);
  assert.equal(c2FootholdAssetMismatch({ asset_id: 10, foothold_id: 2 }, footholds), true);
  assert.equal(c2FootholdAssetMismatch({ asset_id: 10, foothold_id: 3 }, footholds), false);
  assert.equal(c2FootholdAssetMismatch({ asset_id: null, foothold_id: 2 }, footholds), false);

  const findings = [
    { id: 1, name: "A", asset_ids: [10] },
    { id: 2, name: "B", asset_ids: [11] },
    { id: 3, name: "C", asset_ids: [] },
  ];
  assert.equal(c2FindingAssetMismatch({ asset_id: 10, finding_ids: [1, 3] }, findings), false);
  assert.equal(c2FindingAssetMismatch({ asset_id: 10, finding_ids: [2] }, findings), true);
  assert.equal(c2FindingAssetMismatch({ asset_id: 10, finding_ids: [99] }, findings), false);
});

test("linkage payload builders send the documented shapes", () => {
  assert.deepEqual(c2FindingsPayload([1, 2], [3]), { attach: [1, 2], detach: [3] });
  assert.deepEqual(c2AssetPayload(11), { asset_id: 11 });
  assert.deepEqual(c2AssetPayload(null), { asset_id: null });
  assert.deepEqual(c2FootholdPayload(21), { foothold_id: 21 });
  assert.deepEqual(c2FootholdPayload(null), { foothold_id: null });
  assert.equal(
    JSON.stringify(c2CreateFindingPayload({ name: " N ", vulnclass: " rce ", severity: "high", summary: "s", evidence: "e" })),
    JSON.stringify({ name: "N", vulnclass: "rce", severity: "high", summary: "s", evidence: "e" }),
  );
  assert.equal(c2ValidateCreateFinding({ name: "x", vulnclass: "" }), true);
  assert.equal(c2ValidateCreateFinding({ name: " ", vulnclass: "" }), false);
});
