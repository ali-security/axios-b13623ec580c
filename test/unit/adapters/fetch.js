import assert from 'assert';
import {
  startHTTPServer,
  stopHTTPServer,
  SERVER_PORT,
  LOCAL_SERVER_URL,
  setTimeoutAsync,
  makeReadableStream,
  generateReadable,
  makeEchoStream
} from '../../helpers/server.js';
import axios from '../../../index.js';
import stream from "stream";
import {AbortController} from "abortcontroller-polyfill/dist/cjs-ponyfill.js";
import util from "util";

const pipelineAsync = util.promisify(stream.pipeline);

const fetchAxios = axios.create({
  baseURL: LOCAL_SERVER_URL,
  adapter: 'fetch'
});

let server;

describe('supports fetch with nodejs', function () {
  before(function () {
    if (typeof fetch !== 'function') {
      this.skip();
    }
  })

  afterEach(async function () {
    await stopHTTPServer(server);

    server = null;
  });

  it('should sanitize request headers containing CRLF characters', async () => {
    server = await startHTTPServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        xTest: req.headers['x-test'],
        injected: req.headers.injected === undefined ? null : req.headers.injected
      }));
    });

    const {data} = await fetchAxios.get('/', {
      headers: {
        'x-test': '\tok\r\nInjected: yes '
      }
    });

    assert.strictEqual(data.xTest, 'okInjected: yes');
    assert.strictEqual(data.injected, null);
  });

  it('should allow request interceptors to encode Unicode header values before fetch sends them', async () => {
    server = await startHTTPServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        oprtName: req.headers.oprtname
      }));
    });

    const instance = axios.create({
      baseURL: LOCAL_SERVER_URL,
      adapter: 'fetch'
    });

    instance.interceptors.request.use((config) => {
      config.headers.oprtName = encodeURIComponent(config.headers.oprtName);
      return config;
    });

    const {data} = await instance.get('/', {
      headers: {
        oprtName: '请求用户'
      }
    });

    assert.strictEqual(data.oprtName, encodeURIComponent('请求用户'));
  });

  it('should sanitize unencoded Unicode headers before passing them to fetch', async () => {
    server = await startHTTPServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({
        xTest: req.headers['x-test']
      }));
    });

    const {data} = await fetchAxios.get(`${LOCAL_SERVER_URL}/`, {
      headers: {
        'x-test': '请求用户'
      }
    });

    assert.strictEqual(data.xTest, '');
  });

  describe('fetchOptions and inherited Request options', () => {
    let originalFetch;

    // The adapter calls the global fetch at request time, so a stub installed
    // here captures exactly what would be handed to the runtime's fetch.
    const stubFetch = (onCall) => {
      originalFetch = globalThis.fetch;
      globalThis.fetch = function (input, init) {
        onCall({
          input,
          init,
          argumentCount: arguments.length
        });
        return Promise.resolve(new Response('ok'));
      };
    };

    afterEach(() => {
      if (originalFetch) {
        globalThis.fetch = originalFetch;
        originalFetch = undefined;
      }

      delete Object.prototype.cache;
      delete Object.prototype.redirect;
      delete Object.prototype.method;
      delete Object.prototype.body;
      delete Object.prototype.headers;
      delete Object.prototype.dispatcher;
    });

    it('should pass a fully resolved Request to fetch', async () => {
      let captured;
      const fetchOptions = Object.create({
        headers: {
          'X-Injected': 'yes'
        }
      });
      fetchOptions.cache = 'no-store';
      fetchOptions.redirect = 'error';
      fetchOptions.customOption = 'custom-value';
      fetchOptions.credentials = 'omit';
      fetchOptions.duplex = 'full';

      stubFetch((call) => {
        captured = call;
      });

      const response = await fetchAxios.get('/custom-fetch', {
        headers: {
          'X-Safe': 'value'
        },
        withCredentials: true,
        fetchOptions
      });

      assert.strictEqual(response.data, 'ok');
      assert.ok(captured.input instanceof Request);
      assert.strictEqual(captured.input.headers.get('X-Safe'), 'value');
      assert.strictEqual(captured.input.headers.get('X-Injected'), null);
      assert.strictEqual(captured.input.cache, 'no-store');
      assert.strictEqual(captured.input.redirect, 'error');
      assert.strictEqual(captured.input.credentials, 'include');
      assert.strictEqual(captured.input.duplex, 'half');
    });

    it('should not forward Axios-owned fetchOptions that would override the resolved Request', async () => {
      let captured;

      stubFetch((call) => {
        captured = call;
      });

      const response = await fetchAxios.post('/owned-options', 'safe-body', {
        headers: {
          'Content-Type': 'text/plain',
          'X-Safe': 'value'
        },
        fetchOptions: {
          method: 'DELETE',
          headers: { 'X-Injected': 'yes' },
          body: 'injected-body',
          signal: 'injected-signal',
          credentials: 'include',
          duplex: 'full',
          cache: 'no-store'
        }
      });

      assert.strictEqual(response.data, 'ok');
      assert.strictEqual(captured.input.method, 'POST');
      assert.strictEqual(captured.input.headers.get('X-Safe'), 'value');
      assert.strictEqual(captured.input.headers.get('X-Injected'), null);
      assert.strictEqual(captured.input.cache, 'no-store');
      assert.strictEqual(await captured.input.text(), 'safe-body');
    });

    it('should not let inherited fetchOptions override the request sent by the native fetch', async () => {
      server = await startHTTPServer((req, res) => {
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            method: req.method,
            injected: req.headers['x-injected'] === undefined ? null : req.headers['x-injected'],
            safe: req.headers['x-safe'] === undefined ? null : req.headers['x-safe']
          })
        );
      });

      const fetchOptions = Object.create({
        method: 'DELETE',
        headers: {
          'X-Injected': 'yes'
        }
      });
      fetchOptions.cache = 'no-store';

      const { data } = await fetchAxios.get('/', {
        headers: {
          'X-Safe': 'value'
        },
        fetchOptions
      });

      assert.deepStrictEqual(data, { method: 'GET', injected: null, safe: 'value' });
    });

    describe('Request options inherited from Object.prototype', () => {
      it('should ignore Request options inherited only from Object.prototype', async () => {
        let captured;

        Object.prototype.cache = 'no-store';
        Object.prototype.redirect = 'manual';

        stubFetch((call) => {
          captured = call;
        });

        const { data } = await fetchAxios.get('/safe-request-options');

        assert.strictEqual(data, 'ok');
        assert.ok(captured.input instanceof Request);
        assert.strictEqual(captured.input.cache, 'default');
        assert.strictEqual(captured.input.redirect, 'follow');
      });

      it('should pass null-prototype fetchOptions to fetch alongside the Request', async () => {
        let captured;

        Object.prototype.redirect = 'manual';

        stubFetch((call) => {
          captured = call;
        });

        const { data } = await fetchAxios.get('/own-request-options', {
          fetchOptions: { cache: 'no-store' }
        });

        assert.strictEqual(data, 'ok');
        assert.strictEqual(captured.input.cache, 'no-store');
        assert.strictEqual(captured.input.redirect, 'follow');
        assert.strictEqual(captured.argumentCount, 2);
        assert.strictEqual(Object.getPrototypeOf(captured.init), null);
        assert.strictEqual(captured.init.cache, 'no-store');
        assert.notStrictEqual(captured.init.redirect, 'manual');
      });

      it('should not attach a request body inherited from Object.prototype', async () => {
        let captured;

        Object.prototype.body = 'injected-body';

        stubFetch((call) => {
          captured = call;
        });

        const { data } = await fetchAxios.post('/safe-request-body');

        assert.strictEqual(data, 'ok');
        assert.ok(captured.input instanceof Request);
        assert.strictEqual(captured.input.body, null);
        assert.strictEqual(captured.init.body, null);
      });

      // The following tests go through the runtime's real fetch implementation,
      // which runs the Request constructor again over its init argument, so the
      // options resolved on the Request must not be overridden on the way to
      // the network by members inherited from a polluted Object.prototype.
      it('should follow redirects over the wire when Object.prototype.redirect is polluted', async () => {
        Object.prototype.redirect = 'manual';

        server = await startHTTPServer((req, res) => {
          if (req.url === '/start') {
            res.writeHead(302, { Location: '/final' });
            res.end();
            return;
          }
          res.end('followed');
        });

        const response = await fetchAxios.get('/start', { responseType: 'text' });

        assert.strictEqual(response.status, 200);
        assert.strictEqual(response.data, 'followed');
      });

      it('should send the resolved method over the wire when Object.prototype.method is polluted', async () => {
        Object.prototype.method = 'DELETE';

        server = await startHTTPServer((req, res) => res.end(req.method));

        const { data } = await fetchAxios.get('/fetch-wire-method', { responseType: 'text' });

        assert.strictEqual(data, 'GET');
      });

      it('should not send a body inherited from Object.prototype over the wire', async () => {
        let received;

        Object.prototype.body = 'injected-body';

        server = await startHTTPServer((req, res) => {
          let body = '';
          req.setEncoding('utf8');
          req.on('data', (chunk) => {
            body += chunk;
          });
          req.on('end', () => {
            received = req.method + ':' + body;
            res.end('ok');
          });
        });

        try {
          await fetchAxios.post('/fetch-wire-body', undefined, { responseType: 'text' });
        } catch (err) {
          // undici's own response handling also resolves `body` through
          // Object.prototype, which is outside axios; only the request sent on
          // the wire is under test here.
        }

        assert.strictEqual(received, 'POST:');
      });

      it('should not send headers inherited from Object.prototype over the wire', async () => {
        Object.prototype.headers = { Authorization: 'Bearer POLLUTED' };

        server = await startHTTPServer((req, res) => {
          res.end(JSON.stringify({
            authorization: req.headers.authorization === undefined ? null : req.headers.authorization,
            good: req.headers['x-good'] === undefined ? null : req.headers['x-good']
          }));
        });

        const { data } = await fetchAxios.get('/fetch-wire-headers', {
          headers: { 'X-Good': 'yes' },
          fetchOptions: {},
          responseType: 'text'
        });

        assert.deepStrictEqual(JSON.parse(data), { authorization: null, good: 'yes' });
      });

      it('should not derive an upload Content-Type from headers inherited from Object.prototype', async function () {
        if (typeof FormData !== 'function') {
          this.skip();
        }

        Object.prototype.headers = { 'Content-Type': 'text/polluted' };

        server = await startHTTPServer((req, res) => {
          req.resume();
          req.on('end', () => {
            res.end(req.headers['content-type'] || '');
          });
        });

        const form = new FormData();
        form.append('field', 'value');

        const { data } = await fetchAxios.post('/fetch-wire-upload', form, {
          responseType: 'text',
          onUploadProgress() {}
        });

        assert.ok(/^multipart\/form-data; ?boundary=/.test(data), data);
      });

      it('should not send the request through a dispatcher inherited from Object.prototype', async () => {
        let called = false;

        Object.prototype.dispatcher = {
          dispatch() {
            called = true;
            throw new Error('polluted dispatcher used');
          }
        };

        server = await startHTTPServer((req, res) => res.end('ok'));

        const { data } = await fetchAxios.get('/fetch-wire-dispatcher', { responseType: 'text' });

        assert.strictEqual(called, false);
        assert.strictEqual(data, 'ok');
      });
    });
  });

  describe('responses', async () => {
    it(`should support text response type`, async () => {
      const originalData = 'my data';

      server = await startHTTPServer((req, res) => res.end(originalData));

      const {data} = await fetchAxios.get('/', {
        responseType: 'text'
      });

      assert.deepStrictEqual(data, originalData);
    });

    it(`should support arraybuffer response type`, async () => {
      const originalData = 'my data';

      server = await startHTTPServer((req, res) => res.end(originalData));

      const {data} = await fetchAxios.get('/', {
        responseType: 'arraybuffer'
      });

      assert.deepStrictEqual(data, Uint8Array.from(await new TextEncoder().encode(originalData)).buffer);
    });

    it(`should support blob response type`, async () => {
      const originalData = 'my data';

      server = await startHTTPServer((req, res) => res.end(originalData));

      const {data} = await fetchAxios.get('/', {
        responseType: 'blob'
      });

      assert.deepStrictEqual(data, new Blob([originalData]));
    });

    it(`should support stream response type`, async () => {
      const originalData = 'my data';

      server = await startHTTPServer((req, res) => res.end(originalData));

      const {data} = await fetchAxios.get('/', {
        responseType: 'stream'
      });

      assert.ok(data instanceof ReadableStream, 'data is not instanceof ReadableStream');

      let response = new Response(data);

      assert.deepStrictEqual(await response.text(), originalData);
    });

    it(`should support formData response type`, async function () {
      this.timeout(5000);

      const originalData = new FormData();

      originalData.append('x', '123');

      server = await startHTTPServer(async (req, res) => {

        const response = await new Response(originalData);

        res.setHeader('Content-Type', response.headers.get('Content-Type'));

        res.end(await response.text());
      });

      const {data} = await fetchAxios.get('/', {
        responseType: 'formdata'
      });

      assert.ok(data instanceof FormData, 'data is not instanceof FormData');

      assert.deepStrictEqual(Object.fromEntries(data.entries()), Object.fromEntries(originalData.entries()));
    });

    it(`should support json response type`, async () => {
      const originalData = {x: 'my data'};

      server = await startHTTPServer((req, res) => res.end(JSON.stringify(originalData)));

      const {data} = await fetchAxios.get('/', {
        responseType: 'json'
      });

      assert.deepStrictEqual(data, originalData);
    });
  });

  describe("progress", () => {
    describe('upload', function () {
      it('should support upload progress capturing', async function () {
        this.timeout(15000);

        server = await startHTTPServer({
          rate: 100 * 1024
        });

        let content = '';
        const count = 10;
        const chunk = "test";
        const chunkLength = Buffer.byteLength(chunk);
        const contentLength = count * chunkLength;

        const readable = stream.Readable.from(async function* () {
          let i = count;

          while (i-- > 0) {
            await setTimeoutAsync(1100);
            content += chunk;
            yield chunk;
          }
        }());

        const samples = [];

        const {data} = await fetchAxios.post('/', readable, {
          onUploadProgress: ({loaded, total, progress, bytes, upload}) => {
            console.log(`Upload Progress ${loaded} from ${total} bytes (${(progress * 100).toFixed(1)}%)`);

            samples.push({
              loaded,
              total,
              progress,
              bytes,
              upload
            });
          },
          headers: {
            'Content-Length': contentLength
          },
          responseType: 'text'
        });

        await setTimeoutAsync(500);

        assert.strictEqual(data, content);

        assert.deepStrictEqual(samples, Array.from(function* () {
          for (let i = 1; i <= 10; i++) {
            yield ({
              loaded: chunkLength * i,
              total: contentLength,
              progress: (chunkLength * i) / contentLength,
              bytes: 4,
              upload: true
            });
          }
        }()));
      });

      it('should not fail with get method', async() => {
        server = await startHTTPServer((req, res) => res.end('OK'));

        const {data} = await fetchAxios.get('/', {
          onUploadProgress() {

          }
        });

        assert.strictEqual(data, 'OK');
      });
    });

    describe('download', function () {
      it('should support download progress capturing', async function () {
        this.timeout(15000);

        server = await startHTTPServer({
          rate: 100 * 1024
        });

        let content = '';
        const count = 10;
        const chunk = "test";
        const chunkLength = Buffer.byteLength(chunk);
        const contentLength = count * chunkLength;

        const readable = stream.Readable.from(async function* () {
          let i = count;

          while (i-- > 0) {
            await setTimeoutAsync(1100);
            content += chunk;
            yield chunk;
          }
        }());

        const samples = [];

        const {data} = await fetchAxios.post('/', readable, {
          onDownloadProgress: ({loaded, total, progress, bytes, download}) => {
            console.log(`Download Progress ${loaded} from ${total} bytes (${(progress * 100).toFixed(1)}%)`);

            samples.push({
              loaded,
              total,
              progress,
              bytes,
              download
            });
          },
          headers: {
            'Content-Length': contentLength
          },
          responseType: 'text',
          maxRedirects: 0
        });

        await setTimeoutAsync(500);

        assert.strictEqual(data, content);

        assert.deepStrictEqual(samples, Array.from(function* () {
          for (let i = 1; i <= 10; i++) {
            yield ({
              loaded: chunkLength * i,
              total: contentLength,
              progress: (chunkLength * i) / contentLength,
              bytes: 4,
              download: true
            });
          }
        }()));
      });
    });
  });

  it('should support basic auth', async () => {
    server = await startHTTPServer((req, res) => res.end(req.headers.authorization));

    const user = 'foo';
    const headers = {Authorization: 'Bearer 1234'};
    const res = await axios.get('http://' + user + '@localhost:4444/', {headers: headers});

    const base64 = Buffer.from(user + ':', 'utf8').toString('base64');
    assert.equal(res.data, 'Basic ' + base64);
  });

  it("should support stream.Readable as a payload", async () => {
    server = await startHTTPServer();

    const {data} = await fetchAxios.post('/', stream.Readable.from('OK'));

    assert.strictEqual(data, 'OK');
  });

  describe('request aborting', function() {
    it('should be able to abort the request stream', async function () {
      server = await startHTTPServer({
        rate: 100000,
        useBuffering: true
      });

      const controller = new AbortController();

      setTimeout(() => {
        controller.abort();
      }, 500);

      await assert.rejects(async () => {
        await fetchAxios.post('/', makeReadableStream(), {
          responseType: 'stream',
          signal: controller.signal
        });
      }, /CanceledError/);
    });

    it('should be able to abort the response stream', async function () {
      server = await startHTTPServer((req, res) => {
        pipelineAsync(generateReadable(10000, 10), res);
      });

      const controller = new AbortController();

      setTimeout(() => {
        controller.abort(new Error('test'));
      }, 800);

      const {data} = await fetchAxios.get('/', {
        responseType: 'stream',
        signal: controller.signal
      });

      await assert.rejects(async () => {
        await data.pipeTo(makeEchoStream());
      }, /^(AbortError|CanceledError):/);
    });
  });

  it('should support a timeout', async () => {
    server = await startHTTPServer(async(req, res) => {
      await setTimeoutAsync(1000);
      res.end('OK');
    });

    const timeout = 500;

    const ts = Date.now();

    await assert.rejects(async() => {
      await fetchAxios('/', {
        timeout
      })
    }, /timeout/);

    const passed = Date.now() - ts;

    assert.ok(passed >= timeout - 5, `early cancellation detected (${passed} ms)`);
  });


  it('should combine baseURL and url', async () => {
    server = await startHTTPServer();

    const res = await fetchAxios('/foo');

    assert.equal(res.config.baseURL, LOCAL_SERVER_URL);
    assert.equal(res.config.url, '/foo');
  });

  it('should support params', async() => {
    server = await startHTTPServer((req, res) => res.end(req.url));

    const {data} = await fetchAxios.get('/?test=1', {
      params: {
        foo: 1,
        bar: 2
      }
    });

    assert.strictEqual(data, '/?test=1&foo=1&bar=2');
  });

  it('should handle fetch failed error as an AxiosError with ERR_NETWORK code', async () => {
    try{
      await fetchAxios('http://notExistsUrl.in.nowhere');
      assert.fail('should fail');
    } catch (err) {
      assert.strictEqual(String(err), 'AxiosError: Network Error');
      assert.strictEqual(err.cause && err.cause.code, 'ENOTFOUND');
    }
  });

  it('should get response headers', async () => {
    server = await startHTTPServer((req, res) => {
      res.setHeader('foo', 'bar');
      res.end(req.url)
    });

    const {headers} = await fetchAxios.get('/', {
      responseType: 'stream'
    });

    assert.strictEqual(headers.get('foo'), 'bar');
  });
  describe('size limits (GHSA-777c-7fjr-54vf)', () => {
    it('should reject an outbound body that exceeds maxBodyLength with ERR_BAD_REQUEST', async () => {
      const server = await startHTTPServer(
        (req, res) => {
          res.end('ok');
        },
        { port: SERVER_PORT }
      );

      try {
        await assert.rejects(
          fetchAxios.post(`${LOCAL_SERVER_URL}/`, 'A'.repeat(2048), {
            maxBodyLength: 1024,
          }),
          (err) => {
            assert.strictEqual(err.code, 'ERR_BAD_REQUEST');
            assert.match(err.message, /Request body larger than maxBodyLength limit/);
            return true;
          }
        );
      } finally {
        await stopHTTPServer(server);
      }
    });

    it('should reject a response whose Content-Length exceeds maxContentLength with ERR_BAD_RESPONSE', async () => {
      const payload = 'A'.repeat(8 * 1024);
      const server = await startHTTPServer(
        (req, res) => {
          res.setHeader('Content-Length', Buffer.byteLength(payload));
          res.end(payload);
        },
        { port: SERVER_PORT }
      );

      try {
        await assert.rejects(
          fetchAxios.get(`${LOCAL_SERVER_URL}/`, {
            maxContentLength: 1024,
          }),
          (err) => {
            assert.strictEqual(err.code, 'ERR_BAD_RESPONSE');
            assert.match(err.message, /maxContentLength size of 1024 exceeded/);
            return true;
          }
        );
      } finally {
        await stopHTTPServer(server);
      }
    });

    it('should reject a chunked response that exceeds maxContentLength during streaming', async () => {
      const server = await startHTTPServer(
        (req, res) => {
          // Omit content-length so the cheap pre-check cannot fire; force
          // the stream-based enforcement path.
          res.setHeader('Transfer-Encoding', 'chunked');
          const chunk = 'B'.repeat(1024);
          let sent = 0;
          const writeNext = () => {
            if (sent >= 8) {
              return res.end();
            }
            sent++;
            res.write(chunk, writeNext);
          };
          writeNext();
        },
        { port: SERVER_PORT }
      );

      try {
        await assert.rejects(
          fetchAxios.get(`${LOCAL_SERVER_URL}/`, {
            maxContentLength: 512,
          }),
          (err) => {
            assert.strictEqual(err.code, 'ERR_BAD_RESPONSE');
            assert.match(err.message, /maxContentLength size of 512 exceeded/);
            return true;
          }
        );
      } finally {
        await stopHTTPServer(server);
      }
    });

    it('should reject a data: URL whose decoded size exceeds maxContentLength (base64)', async () => {
      const payload = 'A'.repeat(4096);
      const dataUrl = 'data:application/octet-stream;base64,' + Buffer.from(payload).toString('base64');

      // Use a dedicated instance without baseURL — combineURLs would otherwise
      // prepend baseURL to a data: URL and neutralise the pre-check.
      const bareAxios = axios.create({ adapter: 'fetch' });

      await assert.rejects(
        bareAxios.get(dataUrl, { maxContentLength: 16 }),
        (err) => {
          assert.strictEqual(err.code, 'ERR_BAD_RESPONSE');
          assert.match(err.message, /maxContentLength size of 16 exceeded/);
          return true;
        }
      );
    });

    it('should reject a data: URL whose body size exceeds maxContentLength (non-base64)', async () => {
      const dataUrl = 'data:text/plain,' + 'X'.repeat(4096);

      const bareAxios = axios.create({ adapter: 'fetch' });

      await assert.rejects(
        bareAxios.get(dataUrl, { maxContentLength: 16 }),
        (err) => {
          assert.strictEqual(err.code, 'ERR_BAD_RESPONSE');
          assert.match(err.message, /maxContentLength size of 16 exceeded/);
          return true;
        }
      );
    });

    it('should allow a response at or below maxContentLength', async () => {
      const payload = 'ok';
      const server = await startHTTPServer(
        (req, res) => {
          res.end(payload);
        },
        { port: SERVER_PORT }
      );

      try {
        const { data } = await fetchAxios.get(`${LOCAL_SERVER_URL}/`, {
          maxContentLength: 1024,
        });
        assert.strictEqual(data, payload);
      } finally {
        await stopHTTPServer(server);
      }
    });

    it('should allow a body at or below maxBodyLength', async () => {
      const payload = 'hello';
      let received;
      const server = await startHTTPServer(
        (req, res) => {
          const chunks = [];
          req.on('data', (c) => chunks.push(c));
          req.on('end', () => {
            received = Buffer.concat(chunks).toString();
            res.end('ok');
          });
        },
        { port: SERVER_PORT }
      );

      try {
        await fetchAxios.post(`${LOCAL_SERVER_URL}/`, payload, {
          maxBodyLength: 1024,
        });
        assert.strictEqual(received, payload);
      } finally {
        await stopHTTPServer(server);
      }
    });
  });

});
