"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AnalystRecord,
  InvestigationDisposition,
  InvestigationStatus,
} from "@/lib/investigation/types";
import {
  clearLocalAnalystRecords,
  loadAnalystRecords,
  LS_RECORDS_KEY,
  keepUnsavedEdits,
  mergeAnalystRecords,
  parseLocalAnalystRecords,
  readLocalAnalystRecords,
  removeLocalAnalystRecord,
  retryTarget,
  saveAnalystRecord,
  type HeldRecord,
} from "@/lib/storage/investigations";
import { createLatestGate } from "@/lib/storage/latest-gate";
import {
  canRetry,
  parseStoredOutcomes,
  readStoredOutcomes,
  resolveSaveStates,
  SAVE_OUTCOMES_KEY,
  type VersionedState,
} from "@/lib/storage/save-outcome";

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
  const [session, setSession] = useState<Record<string, VersionedState>>({});
  const [stored, setStored] = useState<Record<string, VersionedState>>({});
  const [conflictTimes, setConflictTimes] = useState<Record<string, string>>({});
  const gate = useRef(createLatestGate());
  const pending = useRef<Record<string, HeldRecord>>({});
  // What is on screen, readable by event handlers before React re-renders
  const screen = useRef<Record<string, AnalystRecord>>({});

  const show = useCallback((next: Record<string, AnalystRecord>) => {
    screen.current = next;
    setRecords(next);
  }, []);

  /** Shows data from a load or another tab; an edit only this tab holds stays, as a conflict if the data is newer. */
  const receive = useCallback(
    (next: Record<string, AnalystRecord>, browser: Record<string, AnalystRecord>) => {
      const { records: shown, conflicts } = keepUnsavedEdits(screen.current, next, pending.current, browser);
      show(shown);
      for (const [key, entry] of Object.entries(conflicts)) {
        pending.current[key] = entry;
        setSession((prev) => ({ ...prev, [key]: { state: entry.state, updatedAt: entry.record.updatedAt } }));
        setConflictTimes((prev) => ({ ...prev, [key]: entry.conflictAt ?? "" }));
      }
    },
    [show],
  );

  const receiveLoad = useCallback(
    (loaded: Record<string, AnalystRecord>) =>
      receive(mergeAnalystRecords(screen.current, loaded), readLocalAnalystRecords()),
    [receive],
  );

  // Hydrate from localStorage + optional server sync after mount (SSR-safe)
  useEffect(() => {
    let active = true;

    const hydrate = async () => {
      const local = readLocalAnalystRecords();
      if (active) {
        show(local);
        setStored(readStoredOutcomes());
        setHydrated(true);
      }
      const merged = await loadAnalystRecords();
      if (active) receiveLoad(merged);
    };

    void hydrate();

    const onStorage = (event: StorageEvent) => {
      if (event.key === LS_RECORDS_KEY) {
        const incoming = parseLocalAnalystRecords(event.newValue);
        receive(incoming, incoming);
      }
      if (event.key === SAVE_OUTCOMES_KEY) setStored(parseStoredOutcomes(event.newValue));
    };

    window.addEventListener("storage", onStorage);
    return () => {
      active = false;
      window.removeEventListener("storage", onStorage);
    };
  }, [show, receive, receiveLoad]);

  const getRecord = useCallback(
    (caseKey: string): AnalystRecord => records[caseKey] ?? defaultAnalystRecord(caseKey),
    [records],
  );

  const saveRecord = useCallback(async (next: AnalystRecord): Promise<AnalystRecord> => {
    const stamped: AnalystRecord = {
      ...next,
      updatedAt: new Date().toISOString(),
    };
    // Optimistically update React state; saveAnalystRecord writes localStorage before its first await
    const ticket = gate.current.begin(stamped.caseKey);
    pending.current[stamped.caseKey] = { record: stamped, state: "saving" };
    const { caseKey, updatedAt } = stamped;
    show({ ...screen.current, [caseKey]: stamped });
    setSession((prev) => ({ ...prev, [caseKey]: { state: "saving", updatedAt } }));

    // A response for an older save is dropped so it cannot replace a newer note
    const outcome = await saveAnalystRecord(stamped, { updatedAt });
    const saved = outcome.record;
    if (!gate.current.isLatest(caseKey, ticket)) return saved;
    // A newer version that arrived during the save wins even if the server accepted this one first:
    // the text stays on screen as a conflict, so nothing replaces the newer note without a warning
    const newerSeen = pending.current[caseKey]?.conflictAt;
    const state = newerSeen ? "conflict" : outcome.state;
    const conflictAt = state === "conflict" ? [newerSeen, outcome.conflictAt].filter(Boolean).sort().at(-1) : undefined;
    // A save the server did not confirm stays pending so Retry re-stamps and re-sends it
    if (canRetry(state)) pending.current[caseKey] = { record: stamped, state, conflictAt };
    else delete pending.current[caseKey];
    setSession((prev) => ({ ...prev, [caseKey]: { state, updatedAt } }));
    setStored(readStoredOutcomes());
    setConflictTimes((prev) => ({ ...prev, [caseKey]: conflictAt ?? "" }));
    return saved;
  }, [show]);

  const retrySave = useCallback(
    async (caseKey: string) => {
      // After a reload nothing is pending in memory, so the browser copy is what gets re-sent
      const unsaved = retryTarget(pending.current[caseKey], readLocalAnalystRecords()[caseKey], records[caseKey]);
      if (unsaved) await saveRecord(unsaved);
    },
    [records, saveRecord],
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
    show(removeLocalAnalystRecord(caseKey));
  }, [show]);

  const clearRecords = useCallback(() => {
    clearLocalAnalystRecords();
    show({});
  }, [show]);

  const reloadRecords = useCallback(async () => {
    const merged = await loadAnalystRecords();
    receiveLoad(merged);
    return merged;
  }, [receiveLoad]);

  const saveStates = useMemo(
    () => resolveSaveStates(records, session, stored, readLocalAnalystRecords()),
    [records, session, stored],
  );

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
