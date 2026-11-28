import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface RecordedRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  /** Grows as the body arrives; complete once the request has ended. */
  body: string;
}

export interface FakeServer {
  /** `http://127.0.0.1:<port>`. */
  origin: string;
  port: number;
  /** Every request, recorded as soon as its headers arrive (before the handler runs), in order. */
  requests: RecordedRequest[];
  /** Stops the server and destroys every open connection, a request still waiting for an answer included. */
  close(): Promise<void>;
}

/**
 * A plain http server on 127.0.0.1 that records everything it receives, to stand in for an API or a foreign
 * target. The default handler answers 200 `ok`; a handler that never answers leaves the request open until the
 * client gives up or `close()` is called. Reach it from `safeFetch` with `parsePrivateHosts('127.0.0.1')`.
 */
export async function startFakeServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void = (_req, res) => {
    res.end('ok');
  },
): Promise<FakeServer> {
  const requests: RecordedRequest[] = [];
  const server = createServer((req, res) => {
    const record: RecordedRequest = {
      method: req.method ?? '',
      url: req.url ?? '',
      headers: req.headers,
      body: '',
    };
    requests.push(record);
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      record.body += chunk;
    });
    handler(req, res);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    port,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
