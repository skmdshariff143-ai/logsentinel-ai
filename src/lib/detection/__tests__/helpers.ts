export const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36';
export function apache(ip: string, path: string, o: { status?: number; ua?: string; ts?: string; method?: string } = {}): string {
  const { status = 200, ua = UA, ts = '10/Oct/2023:13:55:36 +0000', method = 'GET' } = o;
  return `${ip} - - [${ts}] "${method} ${path} HTTP/1.1" ${status} 512 "-" "${ua}"`;
}
export function ssh(ts: string, msg: string): string {
  return `${ts} web01 sshd[1234]: ${msg}`;
}
