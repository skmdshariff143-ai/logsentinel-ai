// Tickets per key: a response is applied only if no newer request started for that key meanwhile.
export function createLatestGate() {
  const latest = new Map<string, number>();
  return {
    begin(key: string): number {
      const ticket = (latest.get(key) ?? 0) + 1;
      latest.set(key, ticket);
      return ticket;
    },
    isLatest(key: string, ticket: number): boolean {
      return latest.get(key) === ticket;
    },
  };
}
