"use client";

import { useCallback, useEffect, useState } from "react";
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
} from "@/lib/storage/investigations";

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

    // Background sync with server-side JSON persistence (keeps localStorage copy if offline)
    const saved = await saveAnalystRecord(stamped);
    setRecords((prev) => ({ ...prev, [saved.caseKey]: saved }));
    return saved;
  }, []);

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
    updateStatus,
    updateDisposition,
    updateNote,
    deleteRecord,
    clearRecords,
    reloadRecords,
  };
}
