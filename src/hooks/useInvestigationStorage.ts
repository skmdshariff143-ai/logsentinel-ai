"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type {
  AnalystRecord,
  InvestigationDisposition,
  InvestigationStatus,
} from "@/lib/investigation/types";
import {
  clearLocalAnalystRecords,
  loadAnalystRecords,
  LS_RECORDS_KEY,
  parseLocalAnalystRecords,
  readLocalAnalystRecords,
  removeLocalAnalystRecord,
  saveAnalystRecord,
  upsertLocalAnalystRecord,
  type SaveState,
} from "@/lib/storage/investigations";
import { createLatestGate } from "@/lib/storage/latest-gate";

export type RecordSaveState = SaveState | "saving";

export function defaultAnalystRecord(caseKey: string): AnalystRecord {
  return {
    caseKey,
    status: "New",
    disposition: "Unreviewed",
    note: "",
    updatedAt: "",
  };
}

/**
 * React state + localStorage hook for managing incident investigation statuses,
 * notes, and dispositions across sessions and browser tabs.
 *
 * Writes immediately to React state and localStorage for zero-latency persistence,
 * stays synchronized across browser tabs via the window "storage" event, and
 * merges with `/api/investigations` when available so work also survives server restarts.
 */
export function useInvestigationStorage() {
  const [records, setRecords] = useState<Record<string, AnalystRecord>>({});
  const [hydrated, setHydrated] = useState(false);
  const [saveStates, setSaveStates] = useState<Record<string, RecordSaveState>>({});
  const [conflictTimes, setConflictTimes] = useState<Record<string, string>>({});
  const gate = useRef(createLatestGate());
  const pending = useRef<Record<string, AnalystRecord>>({});

  // Hydrate from localStorage + optional server sync after mount (SSR-safe)
  useEffect(() => {
    let active = true;

    const hydrate = async () => {
      const local = readLocalAnalystRecords();
      if (active) {
        setRecords(local);
        setHydrated(true);
      }
      const merged = await loadAnalystRecords();
      if (active) {
        setRecords(merged);
      }
    };

    void hydrate();

    const onStorage = (event: StorageEvent) => {
      if (event.key !== LS_RECORDS_KEY) return;
      setRecords(parseLocalAnalystRecords(event.newValue));
    };

    window.addEventListener("storage", onStorage);
    return () => {
      active = false;
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const getRecord = useCallback(
    (caseKey: string): AnalystRecord => records[caseKey] ?? defaultAnalystRecord(caseKey),
    [records],
  );

  const saveRecord = useCallback(async (next: AnalystRecord): Promise<AnalystRecord> => {
    const stamped: AnalystRecord = {
      ...next,
      updatedAt: new Date().toISOString(),
    };
    // Optimistically update React state and persist synchronously to localStorage
    setRecords((prev) => ({ ...prev, [stamped.caseKey]: stamped }));
    upsertLocalAnalystRecord(stamped);

    const ticket = gate.current.begin(stamped.caseKey);
    pending.current[stamped.caseKey] = stamped;
    setSaveStates((prev) => ({ ...prev, [stamped.caseKey]: "saving" }));

    // Background sync with the server; a response for an older save is dropped so it cannot replace a newer note
    const { record: saved, state, conflictAt } = await saveAnalystRecord(stamped);
    if (!gate.current.isLatest(stamped.caseKey, ticket)) return saved;
    // A failed or conflicting save stays pending so Retry re-stamps and re-sends it; the local edit is never replaced
    const unsaved = state === "failed" || state === "conflict";
    if (!unsaved) delete pending.current[stamped.caseKey];
    setSaveStates((prev) => ({ ...prev, [stamped.caseKey]: state }));
    setConflictTimes((prev) => ({ ...prev, [stamped.caseKey]: conflictAt ?? "" }));
    if (!unsaved) setRecords((prev) => ({ ...prev, [saved.caseKey]: saved }));
    return saved;
  }, []);

  const retrySave = useCallback(
    async (caseKey: string) => {
      const unsaved = pending.current[caseKey];
      if (unsaved) await saveRecord(unsaved);
    },
    [saveRecord],
  );

  const updateFields = useCallback(
    async (
      caseKey: string,
      patch: Partial<Pick<AnalystRecord, "status" | "disposition" | "note" | "brief">>,
    ): Promise<AnalystRecord> => {
      const base = records[caseKey] ?? defaultAnalystRecord(caseKey);
      return saveRecord({
        ...base,
        ...patch,
        caseKey,
      });
    },
    [records, saveRecord],
  );

  const updateStatus = useCallback(
    (caseKey: string, status: InvestigationStatus) => updateFields(caseKey, { status }),
    [updateFields],
  );

  const updateDisposition = useCallback(
    (caseKey: string, disposition: InvestigationDisposition) => updateFields(caseKey, { disposition }),
    [updateFields],
  );

  const updateNote = useCallback(
    (caseKey: string, note: string) => updateFields(caseKey, { note }),
    [updateFields],
  );

  const deleteRecord = useCallback((caseKey: string) => {
    const next = removeLocalAnalystRecord(caseKey);
    setRecords(next);
  }, []);

  const clearRecords = useCallback(() => {
    clearLocalAnalystRecords();
    setRecords({});
  }, []);

  const reloadRecords = useCallback(async () => {
    const merged = await loadAnalystRecords();
    setRecords(merged);
    return merged;
  }, []);

  return {
    records,
    hydrated,
    getRecord,
    saveRecord,
    saveStates,
    conflictTimes,
    retrySave,
    updateStatus,
    updateDisposition,
    updateNote,
    deleteRecord,
    clearRecords,
    reloadRecords,
  };
}
