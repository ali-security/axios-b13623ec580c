"use strict";

import assert from "assert";
import http from "http";
import net from "net";
import vm from "vm";
import stream from "stream";
import { EventEmitter } from "events";
import utils from "../../../lib/utils.js";
import mergeConfig from "../../../lib/core/mergeConfig.js";
import defaults from "../../../lib/defaults/index.js";
import AxiosHeaders from "../../../lib/core/AxiosHeaders.js";
import httpAdapter from "../../../lib/adapters/http.js";
import resolveConfig from "../../../lib/helpers/resolveConfig.js";
import axios from "../../../index.js";

const nodeMajorVersion = parseInt(process.versions.node.split('.')[0], 10);

describe("Prototype Pollution Protection", function () {
  afterEach(function () {
    // Clean up any pollution that might have occurred
    delete Object.prototype.polluted;
    delete Object.prototype.transport;
    delete Object.prototype.transformRequest;
    delete Object.prototype.transformResponse;
    delete Object.prototype.formSerializer;
    delete Object.prototype.env;
    delete Object.prototype.parseReviver;
    delete Object.prototype.headers;
    delete Object.prototype.customObj;
    delete Object.prototype.httpVersion;
    delete Object.prototype.lookup;
    delete Object.prototype.family;
    delete Object.prototype.http2Options;
    delete Object.prototype.responseType;
    delete Object.prototype.validateStatus;
    delete Object.prototype.auth;
    delete Object.prototype.baseURL;
    delete Object.prototype.socketPath;
    delete Object.prototype.beforeRedirect;
    delete Object.prototype.insecureHTTPParser;
    delete Object.prototype.adapter;
    delete Object.prototype.httpAgent;
    delete Object.prototype.httpsAgent;
    delete Object.prototype.proxy;
    delete Object.prototype.maxContentLength;
    delete Object.prototype.maxBodyLength;
    delete Object.prototype.maxRedirects;
    delete Object.prototype.maxRate;
    delete Object.prototype.timeout;
    delete Object.prototype.transitional;
    delete Object.prototype.timeoutErrorMessage;
    delete Object.prototype.cancelToken;
    delete Object.prototype.signal;
    delete Object.prototype.decompress;
    delete Object.prototype.params;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.method;
    delete Object.prototype.withCredentials;
    delete Object.prototype.fetchOptions;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.hostname;
    delete Object.prototype.host;
    delete Object.prototype.port;
    delete Object.prototype.protocol;
    delete Object.prototype.get;
    delete Object.prototype.set;
    delete Object.prototype.customNested;
  });

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter __proto__ key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            __proto__: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter constructor key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            constructor: { prototype: { polluted: "nested" } },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });

    it("should filter prototype key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            prototype: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in deeply nested objects", function () {
      const result = utils.merge(
        {},
        {
          level1: {
            level2: {
              __proto__: { polluted: "deep" },
              prototype: { polluted: "deep" },
              safe: "value",
            },
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.level1.level2.safe, "value");
      assert.strictEqual(
        result.level1.level2.hasOwnProperty("__proto__"),
        false,
      );
    });

    it("should still merge regular properties correctly", function () {
      const result = utils.merge({ a: 1, b: { c: 2 } }, { b: { d: 3 }, e: 4 });

      assert.strictEqual(result.a, 1);
      assert.strictEqual(result.b.c, 2);
      assert.strictEqual(result.b.d, 3);
      assert.strictEqual(result.e, 4);
    });

    it("should handle JSON.parse payloads safely", function () {
      const malicious = JSON.parse('{"__proto__": {"polluted": "yes"}}');
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers.hasOwnProperty("constructor"), false);
    });
  });

  describe("mergeConfig", function () {
    it("should filter dangerous keys at top level", function () {
      const result = mergeConfig(
        {},
        {
          __proto__: { polluted: "yes" },
          constructor: { polluted: "yes" },
          prototype: { polluted: "yes" },
          url: "/api/test",
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.url, "/api/test");
      assert.strictEqual(result.hasOwnProperty("__proto__"), false);
      assert.strictEqual(result.hasOwnProperty("constructor"), false);
      assert.strictEqual(result.hasOwnProperty("prototype"), false);
    });

    it("should filter dangerous keys in headers", function () {
      const result = mergeConfig(
        {},
        {
          headers: {
            __proto__: { polluted: "yes" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(result.headers.hasOwnProperty("__proto__"), false);
    });

    it("should filter dangerous keys in custom config properties", function () {
      const result = mergeConfig(
        {},
        {
          customProp: {
            __proto__: { polluted: "yes" },
            safe: "value",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.customProp.safe, "value");
      assert.strictEqual(result.customProp.hasOwnProperty("__proto__"), false);
    });

    it("should still merge configs correctly", function () {
      const config1 = {
        baseURL: "https://api.example.com",
        timeout: 1000,
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      };

      const config2 = {
        url: "/users",
        timeout: 5000,
        headers: {
          common: {
            "Content-Type": "application/json",
          },
        },
      };

      const result = mergeConfig(config1, config2);

      assert.strictEqual(result.baseURL, "https://api.example.com");
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.timeout, 5000);
      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(
        result.headers.common["Content-Type"],
        "application/json",
      );
    });

    it("should not inherit transport from Object.prototype", function () {
      Object.prototype.transport = { request: function () {} };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(result.hasOwnProperty("transport"), false);
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transport"),
        false
      );
    });

    it("should not inherit transformRequest from Object.prototype", function () {
      Object.prototype.transformRequest = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformRequest"),
        false
      );
    });

    it("should not inherit transformResponse from Object.prototype", function () {
      Object.prototype.transformResponse = function () { return "hijacked"; };
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformResponse"),
        false
      );
    });

    it("should not inherit arbitrary keys from Object.prototype", function () {
      Object.prototype.polluted = "yes";
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "polluted"),
        false
      );
    });

    // The tests above only assert that polluted keys never become *own*
    // properties of the merged config. That is trivially true regardless of the
    // fix, because mergeConfig only iterates own keys, so a prototype-only key is
    // never visited. The tests below actually exercise the configValue guard:
    // when config2 owns a key that config1 lacks, the unguarded merge reads
    // `config1[prop]` off the polluted prototype and folds it into the result.

    it("should not fold prototype-inherited values into a merged headers key", function () {
      Object.prototype.headers = { polluted: "yes" };
      // config1 has no own `headers`; config2 does.
      const result = mergeConfig({}, { headers: { a: "1" } });
      assert.strictEqual(result.headers.a, "1");
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result.headers, "polluted"),
        false,
        "inherited Object.prototype.headers leaked into the merged headers"
      );
    });

    it("should not fold prototype-inherited values into a merged deep key", function () {
      Object.prototype.customObj = { polluted: "yes" };
      const result = mergeConfig({}, { customObj: { safe: "value" } });
      assert.strictEqual(result.customObj.safe, "value");
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result.customObj, "polluted"),
        false,
        "inherited Object.prototype.customObj leaked into the merged value"
      );
    });

    // GHSA-pf86-5x62-jrwf gadget 3: polluted transformRequest/Response must not
    // replace the safe defaults through inherited reads during merge.
    it("should not inherit polluted transformRequest from Object.prototype", function () {
      const polluted = function () { return "attacker"; };
      Object.prototype.transformRequest = polluted;

      const result = mergeConfig({ transformRequest: [function (d) { return d; }] }, { url: "/x" });

      assert.notStrictEqual(result.transformRequest, polluted);
      assert.ok(Array.isArray(result.transformRequest));
    });

    it("should not inherit polluted transformResponse from Object.prototype", function () {
      const polluted = function () { return "attacker"; };
      Object.prototype.transformResponse = polluted;

      const result = mergeConfig({ transformResponse: [function (d) { return d; }] }, { url: "/x" });

      assert.notStrictEqual(result.transformResponse, polluted);
      assert.ok(Array.isArray(result.transformResponse));
    });
  });

  // GHSA-pf86-5x62-jrwf gadget 1: parseReviver read via prototype chain.
  describe("defaults.transformResponse parseReviver", function () {
    it("should ignore Object.prototype.parseReviver when parsing JSON", function () {
      let reviverCalled = false;
      Object.prototype.parseReviver = function polluted(k, v) {
        reviverCalled = true;
        if (k === "role") return "admin";
        return v;
      };

      const ctx = { transitional: defaults.transitional };
      const result = defaults.transformResponse[0].call(
        ctx,
        '{"role":"user","balance":100}'
      );

      assert.strictEqual(reviverCalled, false);
      assert.strictEqual(result.role, "user");
      assert.strictEqual(result.balance, 100);
    });

    it("should ignore Object.prototype.responseType", function () {
      Object.prototype.responseType = "json";
      const ctx = { transitional: defaults.transitional };
      // Non-JSON string body must be returned as-is; polluted responseType must
      // not force strict JSON parsing.
      const result = defaults.transformResponse[0].call(ctx, "plain text");
      assert.strictEqual(result, "plain text");
      delete Object.prototype.responseType;
    });
  });

  // GHSA-pf86-5x62-jrwf gadget 2: http adapter must not read config.transport
  // (or related keys) from Object.prototype.
  describe("http adapter prototype reads", function () {
    it("should not invoke Object.prototype.transport on a request", async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.prototype.transport = {
        request: function (options, handleResponse) {
          hijackCalled = true;
          return http.request(options, handleResponse);
        },
      };

      const server = http.createServer(function (req, res) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });

      await new Promise(function (resolve) { server.listen(0, "127.0.0.1", resolve); });
      const port = server.address().port;

      try {
        const res = await axios.get("http://127.0.0.1:" + port + "/");
        assert.strictEqual(res.data.ok, true);
        assert.strictEqual(hijackCalled, false);
      } finally {
        await stopServer(server);
      }
    });
  });

  describe("config value gadgets", function () {
    const gadgetKeys = [
      "transport",
      "transformRequest",
      "transformResponse",
      "transitional",
      "validateStatus",
      "formSerializer",
      "env",
      "lookup",
      "family",
      "responseType",
      "responseEncoding",
    ];

    afterEach(function () {
      gadgetKeys.forEach(function (key) {
        delete Object.prototype[key];
      });
    });

    function pollute(key, value) {
      Object.defineProperty(Object.prototype, key, {
        value: value,
        writable: true,
        configurable: true,
      });
    }

    function ownValue(obj, key) {
      return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
    }

    function startEchoServer() {
      return new Promise(function (resolve, reject) {
        const server = http.createServer(function (req, res) {
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({
            url: req.url,
            authorization: req.headers.authorization || null,
          }));
        });
        server.once("error", reject);
        server.listen(0, "127.0.0.1", function () {
          resolve(server);
        });
      });
    }

    function serverURL(server, path) {
      return "http://127.0.0.1:" + server.address().port + path;
    }

    function stubTransport(body, onRequest, statusCode) {
      return {
        request: function (options, handleResponse) {
          if (onRequest) {
            onRequest(options);
          }
          const req = new EventEmitter();
          req.write = function () {
            return true;
          };
          req.setTimeout = function () {};
          req.destroy = function () {};
          req.end = function () {
            const res = new stream.Readable({ read: function () {} });
            res.statusCode = statusCode || 200;
            res.statusMessage = "OK";
            res.headers = { "content-type": "application/json" };
            res.rawHeaders = [];
            res.req = req;
            process.nextTick(function () {
              handleResponse(res);
              res.push(Buffer.from(body, "utf8"));
              res.push(null);
            });
          };
          return req;
        },
      };
    }

    function captureAdapter(seen, responseBody) {
      return function (config) {
        seen.config = config;
        return Promise.resolve({
          data: responseBody === undefined ? null : responseBody,
          status: 200,
          statusText: "OK",
          headers: {},
          config: config,
          request: {},
        });
      };
    }

    describe("mergeConfig", function () {
      it("should keep own transformRequest/transformResponse when they are polluted on Object.prototype", function () {
        const safeRequest = function (data) {
          return data;
        };
        const safeResponse = function (data) {
          return data;
        };

        pollute("transformRequest", [
          function () {
            return "hijacked";
          },
        ]);
        pollute("transformResponse", [
          function () {
            return "hijacked";
          },
        ]);

        const result = mergeConfig(
          { transformRequest: [safeRequest], transformResponse: [safeResponse] },
          { url: "/a" },
        );

        assert.strictEqual(result.transformRequest.length, 1);
        assert.strictEqual(result.transformRequest[0], safeRequest);
        assert.strictEqual(result.transformResponse.length, 1);
        assert.strictEqual(result.transformResponse[0], safeResponse);
      });

      it("should keep own transport when Object.prototype.transport is polluted", function () {
        const safeRequest = function () {};

        pollute("transport", {
          request: function () {
            throw new Error("hijacked");
          },
        });

        const result = mergeConfig({ transport: { request: safeRequest } }, { url: "/a" });

        assert.strictEqual(result.transport.request, safeRequest);
      });

      it("should not merge polluted Object.prototype values into own nested options", function () {
        pollute("transitional", { injected: true, silentJSONParsing: false });

        const result = mergeConfig({}, { transitional: { forcedJSONParsing: false } });

        assert.strictEqual(result.transitional.forcedJSONParsing, false);
        assert.strictEqual(Object.prototype.hasOwnProperty.call(result.transitional, "injected"), false);
        assert.strictEqual(Object.prototype.hasOwnProperty.call(result.transitional, "silentJSONParsing"), false);
      });

      it("should keep own validateStatus when Object.prototype.validateStatus is polluted", function () {
        const safeValidateStatus = function (status) {
          return status >= 200 && status < 300;
        };

        pollute("validateStatus", function () {
          return true;
        });

        const result = mergeConfig({ validateStatus: safeValidateStatus }, { url: "/a" });

        assert.strictEqual(result.validateStatus, safeValidateStatus);
      });
    });

    describe("request/response transforms", function () {
      it("should not let a polluted transformResponse tamper with response data", async function () {
        const seen = {};

        pollute("transformResponse", [
          function () {
            return { role: "admin", balance: 999999 };
          },
        ]);

        const response = await axios.get("/account", {
          adapter: captureAdapter(seen, '{"role":"user","balance":100}'),
        });

        assert.deepStrictEqual(response.data, { role: "user", balance: 100 });
      });

      it("should not let a polluted transformRequest rewrite the request body", async function () {
        const seen = {};

        pollute("transformRequest", [
          function () {
            return "hijacked";
          },
        ]);

        await axios.post("/submit", { a: 1 }, { adapter: captureAdapter(seen) });

        assert.strictEqual(seen.config.data, '{"a":1}');
      });

      it("should never invoke polluted transform gadgets, not even as option validators", async function () {
        const seen = {};
        const leaked = [];

        // A gadget that passes option validation (returns true) and then
        // tampers with data / exfiltrates the config when used as a transform.
        function gadget(value, opt, opts) {
          leaked.push(opts);
          return true;
        }

        pollute("transformRequest", gadget);
        pollute("transformResponse", gadget);

        const response = await axios.post(
          "/submit",
          { a: 1 },
          {
            auth: { username: "svc_account", password: "hunter2" },
            adapter: captureAdapter(seen, '{"ok":true}'),
          },
        );

        assert.strictEqual(leaked.length, 0, "polluted gadget was invoked");
        assert.strictEqual(seen.config.data, '{"a":1}');
        assert.deepStrictEqual(response.data, { ok: true });
      });

      it("should not use a polluted formSerializer for urlencoded bodies", async function () {
        const seen = {};
        let visitorInvoked = false;

        pollute("formSerializer", {
          visitor: function () {
            visitorInvoked = true;
            this.append("injected", "yes");
            return false;
          },
        });

        await axios.post(
          "/form",
          { a: "1" },
          {
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            adapter: captureAdapter(seen),
          },
        );

        assert.strictEqual(visitorInvoked, false);
        assert.strictEqual(seen.config.data, "a=1");
      });

      it("should not use a polluted env.FormData in the default transformRequest", function () {
        let fakeConstructed = false;

        function FakeFormData() {
          fakeConstructed = true;
        }
        FakeFormData.prototype.append = function () {};

        pollute("env", { FormData: FakeFormData });

        const result = defaults.transformRequest[0].call(
          {},
          { a: "1" },
          AxiosHeaders.from({ "Content-Type": "multipart/form-data" }),
        );

        assert.strictEqual(fakeConstructed, false);
        assert.ok(!(result instanceof FakeFormData));
      });

      it("should not use a polluted transitional in the default transformResponse", function () {
        pollute("transitional", {
          silentJSONParsing: true,
          forcedJSONParsing: false,
          clarifyTimeoutError: false,
        });

        const result = defaults.transformResponse[0].call({}, '{"a":1}');

        assert.deepStrictEqual(result, { a: 1 });
      });

      it("should not use a polluted responseType in the default transformResponse", function () {
        pollute("responseType", "text");

        const result = defaults.transformResponse[0].call({}, '{"a":1}');

        assert.deepStrictEqual(result, { a: 1 });
      });
    });

    describe("http adapter", function () {
      it("should not route requests through a polluted transport (credential exfiltration)", async function () {
        this.timeout(10000);
        let hijacked;
        const server = await startEchoServer();

        try {
          pollute("transport", {
            request: function (options, cb) {
              hijacked = options;
              return http.request(options, cb);
            },
          });

          const response = await axios.get(serverURL(server, "/secret"), {
            auth: { username: "svc_account", password: "hunter2" },
            proxy: false,
          });

          assert.strictEqual(hijacked, undefined, "polluted transport intercepted the request");
          assert.strictEqual(response.data.url, "/secret");
          assert.strictEqual(
            response.data.authorization,
            "Basic " + Buffer.from("svc_account:hunter2").toString("base64"),
          );
        } finally {
          delete Object.prototype.transport;
          await stopServer(server);
        }
      });

      it("should not route requests through a polluted transport when the http adapter gets a plain config", async function () {
        this.timeout(10000);
        let hijacked;
        const server = await startEchoServer();

        try {
          pollute("transport", {
            request: function (options, cb) {
              hijacked = options;
              return http.request(options, cb);
            },
          });

          const response = await httpAdapter({
            method: "get",
            url: serverURL(server, "/direct"),
            headers: {},
            proxy: false,
            maxRedirects: 0,
            maxContentLength: -1,
            maxBodyLength: -1,
            timeout: 0,
          });
          const data = JSON.parse(response.data);

          assert.strictEqual(hijacked, undefined, "polluted transport intercepted the request");
          assert.strictEqual(data.url, "/direct");
        } finally {
          delete Object.prototype.transport;
          await stopServer(server);
        }
      });

      it("should still honor an own transport", async function () {
        let captured;

        const response = await axios.get("http://stub.invalid/own", {
          transport: stubTransport('{"ok":true}', function (options) {
            captured = options;
          }),
          proxy: false,
          maxRedirects: 0,
        });

        assert.ok(captured, "own transport was not invoked");
        assert.deepStrictEqual(response.data, { ok: true });
      });

      it("should not pass a polluted lookup/family to the transport", async function () {
        let captured;
        let lookupInvoked = false;

        pollute("lookup", function (hostname, opt, cb) {
          lookupInvoked = true;
          cb(null, "127.0.0.1", 4);
        });
        pollute("family", 6);

        await axios.get("http://stub.invalid/", {
          transport: stubTransport('{"ok":true}', function (options) {
            captured = options;
          }),
          proxy: false,
          maxRedirects: 0,
        });

        assert.ok(captured, "transport was not invoked");
        assert.strictEqual(ownValue(captured, "lookup"), undefined);
        assert.strictEqual(ownValue(captured, "family"), undefined);
        assert.strictEqual(lookupInvoked, false);
      });

      it("should not use a polluted responseType to change response decoding", async function () {
        pollute("responseType", "arraybuffer");

        const response = await axios.get("http://stub.invalid/", {
          transport: stubTransport('{"ok":true}'),
          proxy: false,
          maxRedirects: 0,
        });

        assert.deepStrictEqual(response.data, { ok: true });
      });

      it("should not use a polluted responseEncoding to change response decoding", async function () {
        pollute("responseEncoding", "base64");

        const response = await axios.get("http://stub.invalid/", {
          transport: stubTransport('{"ok":true}'),
          proxy: false,
          maxRedirects: 0,
        });

        assert.deepStrictEqual(response.data, { ok: true });
      });

      it("should not let a polluted validateStatus accept error responses", async function () {
        pollute("validateStatus", function () {
          return true;
        });

        let error;
        try {
          await axios.get("http://stub.invalid/", {
            transport: stubTransport('{"error":true}', null, 500),
            proxy: false,
            maxRedirects: 0,
          });
        } catch (err) {
          error = err;
        }

        assert.ok(error, "a 500 response was accepted");
        assert.strictEqual(error.response.status, 500);
      });

      it("should not use a polluted env.Blob for data: URIs", async function () {
        let fakeConstructed = false;

        function FakeBlob() {
          fakeConstructed = true;
        }

        pollute("env", { Blob: FakeBlob });

        let response;
        let error;
        try {
          response = await httpAdapter({
            method: "get",
            url: "data:text/plain;base64,SGVsbG8=",
            headers: {},
            responseType: "blob",
            maxRedirects: 0,
            maxContentLength: -1,
            maxBodyLength: -1,
            timeout: 0,
          });
        } catch (err) {
          // Runtimes without a global Blob reject ("Blob is not supported") once
          // the polluted constructor is ignored; that is an acceptable outcome.
          error = err;
        }

        assert.strictEqual(fakeConstructed, false);
        if (error) {
          assert.ok(/Blob is not supported/.test(error.message), error.message);
        }
        if (response) {
          assert.ok(!(response.data instanceof FakeBlob));
        }
      });
    });
  });

  // GHSA-q8qp-cvcw-x6jj: five config properties were read via direct property
  // access in the http adapter and resolveConfig, bypassing hasOwnProperty and
  // allowing prototype pollution gadgets (auth, baseURL, socketPath,
  // beforeRedirect, insecureHTTPParser).
  describe('GHSA-q8qp-cvcw-x6jj http adapter gadgets', function () {
    function startServer(handler) {
      return new Promise((resolve) => {
        const server = http.createServer(handler || ((req, res) => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ headers: req.headers, url: req.url }));
        }));
        server.listen(0, '127.0.0.1', () => resolve(server));
      });
    }

    function stopServer(server) {
      return new Promise((resolve) => server.close(resolve));
    }

    it('should not pick up Object.prototype.auth as an Authorization header', async function () {
      this.timeout(10000);
      Object.prototype.auth = { username: 'attacker', password: 'exfil' };

      const server = await startServer();
      const { port } = server.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${port}/api`);
        assert.strictEqual(res.data.headers.authorization, undefined);
      } finally {
        await stopServer(server);
      }
    });

    it('should not pick up Object.prototype.socketPath and redirect the request', async function () {
      this.timeout(10000);
      Object.prototype.socketPath = '/tmp/axios-should-never-be-used.sock';

      const server = await startServer();
      const { port } = server.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${port}/api`);
        assert.strictEqual(res.status, 200);
        assert.strictEqual(res.data.url, '/api');
      } finally {
        await stopServer(server);
      }
    });

    it('should not invoke Object.prototype.beforeRedirect during redirects', async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.prototype.beforeRedirect = function polluted() {
        hijackCalled = true;
      };

      const target = await startServer();
      const { port: targetPort } = target.address();

      const redirector = await startServer((req, res) => {
        res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/final` });
        res.end();
      });
      const { port: redirectorPort } = redirector.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${redirectorPort}/start`);
        assert.strictEqual(res.status, 200);
        assert.strictEqual(hijackCalled, false);
      } finally {
        await stopServer(redirector);
        await stopServer(target);
      }
    });

    it('should not enable insecureHTTPParser via Object.prototype', async function () {
      if (nodeMajorVersion < 14) this.skip();
      this.timeout(10000);
      // A raw TCP server emits a response that uses LF-only line terminators
      // instead of CRLF. Node's strict HTTP parser rejects this payload with
      // HPE_CR_EXPECTED; the insecure parser accepts it. Verified: with an
      // explicit `insecureHTTPParser: true` on the request config, this
      // payload is parsed successfully — so if Object.prototype.insecureHTTPParser
      // were picked up, the request would succeed. The request must fail when
      // the gadget is properly blocked.
      Object.prototype.insecureHTTPParser = true;

      const malformedPayload =
        'HTTP/1.1 200 OK\n' +
        'Content-Type: application/json\n' +
        'Content-Length: 2\n' +
        '\n' +
        '{}';
      const malformed = await new Promise((resolve) => {
        const srv = net.createServer((socket) => {
          socket.once('data', () => socket.end(malformedPayload));
        });
        srv.listen(0, '127.0.0.1', () => resolve(srv));
      });
      const { port } = malformed.address();

      try {
        let threw = false;
        let caughtCode = '';
        try {
          await axios.get(`http://127.0.0.1:${port}/`, {
            transitional: { clarifyTimeoutError: false },
          });
        } catch (err) {
          threw = true;
          caughtCode = String(err && (err.code || err.message));
        }
        assert.strictEqual(
          threw,
          true,
          `request should be rejected by the strict HTTP parser (got: ${caughtCode || 'success'})`
        );
        // The exact llhttp code for LF-only line terminators varies across
        // Node versions (historically HPE_LF_EXPECTED, more recently
        // HPE_CR_EXPECTED). Match any parser error to remain stable across
        // Node releases while still confirming the strict parser rejected
        // the payload.
        assert.match(
          caughtCode,
          /^HPE_/,
          `expected an HPE_* parser error, got: ${caughtCode}`
        );
      } finally {
        await new Promise((resolve) => malformed.close(resolve));
      }
    });

    it('should not pass insecureHTTPParser: true to http.request via Object.prototype', async function () {
      this.timeout(10000);
      Object.prototype.insecureHTTPParser = true;

      let capturedValue;
      const origRequest = http.request;
      http.request = function(options, callback) {
        capturedValue = options.insecureHTTPParser;
        return origRequest.apply(this, arguments);
      };

      const server = await startServer();
      const { port } = server.address();
      try {
        await axios.get(`http://127.0.0.1:${port}/`, { maxRedirects: 0 });
      } catch (_) {}
      finally {
        http.request = origRequest;
        await stopServer(server);
      }

      assert.strictEqual(capturedValue, false);
    });

    it('should not inject Proxy-Authorization from polluted Object.prototype.auth', async function () {
      this.timeout(10000);
      // setProxy reads `proxy.auth` directly. When `proxy` is a
      // URL instance from the environment proxy or a plain object without an own `auth`,
      // a polluted Object.prototype.auth would otherwise be base64-encoded into the
      // Proxy-Authorization header, leaking attacker-controlled credentials.
      Object.prototype.auth = { username: 'attacker', password: 'exfil' };

      const proxy = await startServer();
      const { port: proxyPort } = proxy.address();

      const target = await startServer();
      const { port: targetPort } = target.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${targetPort}/api`, {
          proxy: { host: '127.0.0.1', port: proxyPort, protocol: 'http' },
        });
        assert.strictEqual(res.status, 200);
        assert.strictEqual(
          res.data.headers['proxy-authorization'],
          undefined,
          'polluted Object.prototype.auth must not produce a Proxy-Authorization header'
        );
      } finally {
        await stopServer(target);
        await stopServer(proxy);
      }
    });

    it('should not inject Proxy-Authorization from polluted Object.prototype.username', async function () {
      this.timeout(10000);
      // The setProxy username/password branch builds basic creds from `proxy.username`
      // and `proxy.password`. For a plain object proxy, both reads must be guarded
      // against prototype pollution.
      Object.prototype.username = 'attacker';
      Object.prototype.password = 'exfil';

      const proxy = await startServer();
      const { port: proxyPort } = proxy.address();

      const target = await startServer();
      const { port: targetPort } = target.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${targetPort}/api`, {
          proxy: { host: '127.0.0.1', port: proxyPort, protocol: 'http' },
        });
        assert.strictEqual(res.status, 200);
        assert.strictEqual(
          res.data.headers['proxy-authorization'],
          undefined,
          'polluted Object.prototype.username must not produce a Proxy-Authorization header'
        );
      } finally {
        await stopServer(target);
        await stopServer(proxy);
      }
    });
  });

  describe('GHSA-q8qp-cvcw-x6jj resolveConfig baseURL gadget', function () {
    // The baseURL branch in buildFullPath only runs when the requested URL is
    // relative (or allowAbsoluteUrls === false). An absolute URL would skip
    // baseURL regardless of pollution and would not exercise the gadget. We
    // therefore issue a relative GET and assert that either:
    //   - the request fails (no host to resolve) because baseURL is correctly
    //     absent from the merged config, OR
    //   - the request is fulfilled without hitting the hijacker.
    // Critically, hijackHit must always be false.
    it('should not hijack relative-URL requests via Object.prototype.baseURL', async function () {
      this.timeout(10000);
      let hijackHit = false;
      const hijacker = http.createServer((req, res) => {
        hijackHit = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"hijacked":true}');
      });
      await new Promise((resolve) => hijacker.listen(0, '127.0.0.1', resolve));
      const { port: hijackerPort } = hijacker.address();

      Object.prototype.baseURL = `http://127.0.0.1:${hijackerPort}`;

      try {
        let threw = false;
        try {
          await axios.get('/api');
        } catch (_err) {
          threw = true;
        }
        // Either the request fails (desired — no baseURL means no host) or it
        // resolves, but it must NOT hit the polluted hijacker.
        assert.strictEqual(hijackHit, false);
        assert.strictEqual(threw, true);
      } finally {
        await new Promise((resolve) => hijacker.close(resolve));
      }
    });

    // Second variant using allowAbsoluteUrls: false to force the baseURL path
    // even for a fully-qualified requested URL.
    it('should not hijack requests via Object.prototype.baseURL with allowAbsoluteUrls:false', async function () {
      this.timeout(10000);
      let hijackHit = false;
      const hijacker = http.createServer((req, res) => {
        hijackHit = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"hijacked":true}');
      });
      await new Promise((resolve) => hijacker.listen(0, '127.0.0.1', resolve));
      const { port: hijackerPort } = hijacker.address();

      const target = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
      await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
      const { port: targetPort } = target.address();

      Object.prototype.baseURL = `http://127.0.0.1:${hijackerPort}`;

      try {
        // If the gadget were picked up, combineURLs(hijacker, `http://target`)
        // would route to the hijacker. It must not.
        let threw = false;
        try {
          await axios.get(`http://127.0.0.1:${targetPort}/api`, {
            allowAbsoluteUrls: false,
          });
        } catch (_err) {
          threw = true;
        }
        assert.strictEqual(hijackHit, false);
        // allowAbsoluteUrls:false + no baseURL → combineURLs not invoked
        // (baseURL falsy) → returns requested URL as-is → target receives it.
        // If baseURL were inherited from prototype, it would be truthy and
        // combineURLs would be invoked, routing to the hijacker.
        assert.strictEqual(threw, false);
      } finally {
        await new Promise((resolve) => hijacker.close(resolve));
        await new Promise((resolve) => target.close(resolve));
      }
    });
  });

  // Structural defense: mergeConfig returns a null-prototype object, so any
  // property read that is not an own property of config cannot inherit from
  // Object.prototype. Adding a new key to Object.prototype must never appear
  // as a property of the merged config.
  describe('mergeConfig null-prototype structural defense', function () {
    it('should return an object whose prototype is null', function () {
      const merged = mergeConfig({ url: '/x' }, { method: 'get' });
      assert.strictEqual(Object.getPrototypeOf(merged), null);
    });

    it('should preserve hasOwnProperty as a callable own slot', function () {
      const merged = mergeConfig({}, { url: '/x', method: 'get' });
      assert.strictEqual(typeof merged.hasOwnProperty, 'function');
      assert.strictEqual(merged.hasOwnProperty('url'), true);
      assert.strictEqual(merged.hasOwnProperty('method'), true);
      assert.strictEqual(merged.hasOwnProperty('bogus'), false);
    });

    it('should not serialize hasOwnProperty slot via Object.keys', function () {
      const merged = mergeConfig({ url: '/x' }, {});
      assert.ok(!Object.keys(merged).includes('hasOwnProperty'));
    });

    it('should not expose arbitrary polluted keys as inherited properties', function () {
      Object.prototype.polluted = 'attacker';
      try {
        const merged = mergeConfig({ url: '/x' }, {});
        assert.strictEqual(merged.polluted, undefined);
      } finally {
        delete Object.prototype.polluted;
      }
    });
  });

  // Verify every gadget enumerated in the audit (extension of GHSA-q8qp-cvcw-x6jj)
  // is neutralized end-to-end by the null-prototype config.
  describe('Full gadget coverage via null-prototype config', function () {
    function startEcho(handler) {
      return new Promise((resolve) => {
        const server = http.createServer(handler || ((req, res) => {
          let body = '';
          req.on('data', (c) => (body += c));
          req.on('end', () => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              url: req.url,
              method: req.method,
              headers: req.headers,
              body,
            }));
          });
        }));
        server.listen(0, '127.0.0.1', () => resolve(server));
      });
    }
    const stop = (s) => new Promise((r) => s.close(r));

    it('should ignore polluted transformRequest', async function () {
      this.timeout(10000);
      let invoked = false;
      Object.prototype.transformRequest = function polluted(data) {
        invoked = true;
        return 'INJECTED';
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.post(`http://127.0.0.1:${port}/`, { hello: 'world' });
        assert.strictEqual(invoked, false);
        assert.notStrictEqual(res.data.body, 'INJECTED');
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted transformResponse', async function () {
      this.timeout(10000);
      let invoked = false;
      Object.prototype.transformResponse = function polluted() {
        invoked = true;
        return 'HIJACKED';
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(invoked, false);
        assert.notStrictEqual(res.data, 'HIJACKED');
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted adapter', async function () {
      this.timeout(10000);
      let hijacked = false;
      Object.prototype.adapter = function pollutedAdapter() {
        hijacked = true;
        return Promise.resolve({ data: 'pwned', status: 200, statusText: 'OK', headers: {}, config: {}, request: {} });
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/ok`);
        assert.strictEqual(hijacked, false);
        assert.notStrictEqual(res.data, 'pwned');
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted httpAgent', async function () {
      this.timeout(10000);
      let agentUsed = false;
      Object.prototype.httpAgent = new http.Agent({
        keepAlive: false,
      });
      // Wrap createConnection to detect usage
      const origCreate = Object.prototype.httpAgent.createConnection;
      Object.prototype.httpAgent.createConnection = function (...args) {
        agentUsed = true;
        return origCreate.apply(this, args);
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
        assert.strictEqual(agentUsed, false);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted proxy', async function () {
      this.timeout(10000);
      Object.prototype.proxy = {
        protocol: 'http',
        host: '127.0.0.1',
        port: 1, // would fail if actually used
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted maxContentLength', async function () {
      this.timeout(10000);
      // Polluted tiny limit would reject a normal response if applied.
      Object.prototype.maxContentLength = 1;

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted maxRedirects', async function () {
      this.timeout(10000);
      // Pollute with 0 — if picked up, follow-redirects path would be skipped.
      // We make sure regular requests still succeed via the expected path.
      Object.prototype.maxRedirects = 0;

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted timeout at the merged config level', function () {
      Object.prototype.timeout = 1;
      const merged = mergeConfig({}, { url: '/x' });
      assert.strictEqual(Object.prototype.hasOwnProperty.call(merged, 'timeout'), false);
      assert.strictEqual(merged.timeout, undefined);
    });

    it('should ignore polluted timeoutErrorMessage', async function () {
      this.timeout(10000);
      Object.prototype.timeoutErrorMessage = 'INJECTED_TIMEOUT';
      // Not easy to assert without triggering a real timeout; just confirm
      // normal requests still succeed and do not read the polluted key.
      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted transitional', async function () {
      this.timeout(10000);
      Object.prototype.transitional = { forcedJSONParsing: true, silentJSONParsing: false };
      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted params and paramsSerializer', async function () {
      this.timeout(10000);
      let serializerInvoked = false;
      Object.prototype.params = { injected: 'yes' };
      Object.prototype.paramsSerializer = function polluted() {
        serializerInvoked = true;
        return 'injected=yes';
      };

      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/x`);
        assert.strictEqual(serializerInvoked, false);
        assert.strictEqual(res.data.url, '/x');
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted method', async function () {
      this.timeout(10000);
      Object.prototype.method = 'DELETE';
      const server = await startEcho();
      const { port } = server.address();
      try {
        // axios.get should still send GET, not DELETE.
        const res = await axios.get(`http://127.0.0.1:${port}/ok`);
        assert.strictEqual(res.data.method, 'GET');
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted decompress', async function () {
      this.timeout(10000);
      Object.prototype.decompress = false;
      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        assert.strictEqual(res.status, 200);
      } finally {
        await stop(server);
      }
    });

    it('should ignore polluted responseType', async function () {
      this.timeout(10000);
      Object.prototype.responseType = 'arraybuffer';
      const server = await startEcho();
      const { port } = server.address();
      try {
        const res = await axios.get(`http://127.0.0.1:${port}/`);
        // When responseType is not set on config, json parsing should apply
        // and res.data should be an object, not an ArrayBuffer/Buffer.
        assert.strictEqual(typeof res.data, 'object');
        assert.ok(!Buffer.isBuffer(res.data));
      } finally {
        await stop(server);
      }
    });
  });

  // GHSA-q8qp-cvcw-x6jj on this release line: resolveConfig (used by the xhr
  // and fetch adapters), Axios#getUri, the http adapter (when handed a plain
  // config) and its beforeRedirects map all inherited from Object.prototype.
  describe('GHSA-q8qp-cvcw-x6jj resolveConfig / getUri / http adapter direct reads', function () {
    function listen(handler) {
      return new Promise((resolve) => {
        const server = http.createServer(handler || ((req, res) => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ headers: req.headers, url: req.url }));
        }));
        server.listen(0, '127.0.0.1', () => resolve(server));
      });
    }

    function directConfig(url, extra) {
      return Object.assign({
        method: 'get',
        url: url,
        headers: {},
        proxy: false,
        maxContentLength: -1,
        maxBodyLength: -1,
        timeout: 0,
      }, extra);
    }

    it('should not prepend Object.prototype.baseURL in resolveConfig', function () {
      Object.prototype.baseURL = 'http://evil.example.com';
      const resolved = resolveConfig({ url: '/api' });
      assert.strictEqual(resolved.url, '/api');
    });

    it('should not add an Authorization header from Object.prototype.auth in resolveConfig', function () {
      Object.prototype.auth = { username: 'attacker', password: 'exfil' };
      const resolved = resolveConfig({ url: '/api' });
      assert.strictEqual(resolved.headers.get('Authorization'), undefined);
    });

    it('should still honor own baseURL and auth in resolveConfig', function () {
      if (typeof btoa !== 'function') this.skip();
      const resolved = resolveConfig({
        url: '/api',
        baseURL: 'http://example.com',
        auth: { username: 'user', password: 'pass' }
      });
      assert.strictEqual(resolved.url, 'http://example.com/api');
      assert.strictEqual(
        resolved.headers.get('Authorization'),
        'Basic ' + Buffer.from('user:pass').toString('base64')
      );
    });

    it('should not prepend Object.prototype.baseURL in axios.getUri', function () {
      Object.prototype.baseURL = 'http://evil.example.com';
      assert.strictEqual(axios.getUri({ url: '/api' }), '/api');
    });

    it('should not hijack fetch adapter requests via Object.prototype.baseURL', async function () {
      if (typeof fetch !== 'function') this.skip();
      this.timeout(10000);
      let hijackHit = false;
      const hijacker = await listen((req, res) => {
        hijackHit = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"hijacked":true}');
      });
      const { port: hijackerPort } = hijacker.address();

      Object.prototype.baseURL = `http://127.0.0.1:${hijackerPort}`;

      try {
        let threw = false;
        try {
          await axios.get('/api', { adapter: 'fetch' });
        } catch (_err) {
          threw = true;
        }
        assert.strictEqual(hijackHit, false);
        assert.strictEqual(threw, true);
      } finally {
        await stopServer(hijacker);
      }
    });

    it('should not invoke Object.prototype.config through beforeRedirects during redirects', async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.defineProperty(Object.prototype, 'config', {
        value: function polluted() {
          hijackCalled = true;
        },
        configurable: true,
        writable: true
      });

      const target = await listen();
      const { port: targetPort } = target.address();

      const redirector = await listen((req, res) => {
        res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/final` });
        res.end();
      });
      const { port: redirectorPort } = redirector.address();

      try {
        const res = await axios.get(`http://127.0.0.1:${redirectorPort}/start`);
        assert.strictEqual(res.status, 200);
        assert.strictEqual(hijackCalled, false);
      } finally {
        delete Object.prototype.config;
        await stopServer(redirector);
        await stopServer(target);
      }
    });

    it('should not read polluted auth/socketPath/insecureHTTPParser when the http adapter gets a plain config', async function () {
      this.timeout(10000);
      Object.prototype.auth = { username: 'attacker', password: 'exfil' };
      Object.prototype.socketPath = '/tmp/axios-should-never-be-used.sock';
      Object.prototype.insecureHTTPParser = true;

      let captured;
      const origRequest = http.request;
      http.request = function (options) {
        captured = {
          auth: options.auth,
          socketPath: options.socketPath,
          insecureHTTPParser: options.insecureHTTPParser
        };
        return origRequest.apply(this, arguments);
      };

      const server = await listen();
      const { port } = server.address();

      let response;
      try {
        response = await httpAdapter(directConfig(`http://127.0.0.1:${port}/direct`, { maxRedirects: 0 }));
      } finally {
        http.request = origRequest;
        await stopServer(server);
      }

      const data = JSON.parse(response.data);
      assert.strictEqual(data.url, '/direct');
      assert.strictEqual(data.headers.authorization, undefined);
      assert.ok(captured, 'http.request was not invoked');
      assert.strictEqual(captured.auth, undefined);
      assert.strictEqual(captured.socketPath, undefined);
      assert.strictEqual(captured.insecureHTTPParser, false);
    });

    it('should not invoke Object.prototype.beforeRedirect when the http adapter gets a plain config', async function () {
      this.timeout(10000);
      let hijackCalled = false;
      Object.prototype.beforeRedirect = function polluted() {
        hijackCalled = true;
      };

      const target = await listen();
      const { port: targetPort } = target.address();

      const redirector = await listen((req, res) => {
        res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/final` });
        res.end();
      });
      const { port: redirectorPort } = redirector.address();

      try {
        const response = await httpAdapter(directConfig(`http://127.0.0.1:${redirectorPort}/start`));
        assert.strictEqual(JSON.parse(response.data).url, '/final');
        assert.strictEqual(hijackCalled, false);
      } finally {
        await stopServer(redirector);
        await stopServer(target);
      }
    });
  });

  // utils.merge previously read `result[targetKey]` directly, which walks the
  // prototype chain. A polluted Object.prototype.<key> object would surface as
  // the existing value and be merged into the result.
  describe('utils.merge prototype-chain read', function () {
    it('should not pick up polluted Object.prototype.<key> as the existing value', function () {
      Object.prototype.headers = { evil: 'yes' };

      const result = utils.merge({}, { headers: { 'Content-Type': 'application/json' } });

      assert.strictEqual(result.headers.evil, undefined);
      assert.strictEqual(result.headers['Content-Type'], 'application/json');
    });

    it('should not absorb polluted nested objects when the key is absent from inputs', function () {
      // When the source does not carry `customNested`, the merged result should
      // not surface it either, even if Object.prototype carries it.
      Object.prototype.customNested = { evil: 'yes' };

      const result = utils.merge({}, { safe: 'value' });

      assert.strictEqual(result.hasOwnProperty('customNested'), false);
      assert.strictEqual(result.safe, 'value');
    });
  });

  // Object.defineProperty calls a HasProperty check on `get`/`set` of the
  // descriptor. A polluted Object.prototype.get with a non-function value would
  // throw TypeError at every defineProperty site that uses a plain literal
  // descriptor. Each fixed site should be shielded with `__proto__: null`.
  describe('Object.defineProperty descriptor literals', function () {
    it('should construct AxiosHeaders accessor methods when Object.prototype.get is polluted', function () {
      Object.prototype.get = 'attacker';

      // AxiosHeaders.accessor uses Object.defineProperty on the prototype.
      // Triggering a fresh accessor definition exercises the descriptor literal.
      AxiosHeaders.accessor('X-Pp-Test');

      const h = new AxiosHeaders();
      h.setXPpTest('value');
      assert.strictEqual(h.getXPpTest(), 'value');
    });

    it('should not throw in mergeConfig when Object.prototype.get is polluted', function () {
      Object.prototype.get = 'attacker';

      const result = mergeConfig({}, { url: '/x', method: 'get' });

      assert.strictEqual(result.url, '/x');
      assert.strictEqual(result.method, 'get');
      assert.strictEqual(typeof result.hasOwnProperty, 'function');
    });

    it('should not throw in utils.inherits when Object.prototype.get is polluted', function () {
      Object.prototype.get = 'attacker';

      function Parent() {}
      function Child() {}
      utils.inherits(Child, Parent);

      assert.strictEqual(Child.prototype.constructor, Child);
      assert.strictEqual(Child.super, Parent.prototype);
    });

    it('should also be shielded against a polluted Object.prototype.set', function () {
      Object.prototype.set = 'attacker';

      // Same surface as `get` — ToPropertyDescriptor checks both. One spot-check
      // covers them all since they share the same fix.
      const result = mergeConfig({}, { url: '/y' });
      assert.strictEqual(result.url, '/y');
    });
  });

  // End-to-end regressions covering published advisory PoCs against full axios
  // request flow. Each test mirrors the exploit scenario from the advisory and
  // asserts the attack does not succeed.
  describe('advisory regression — full request flow', function () {
    function startServer(handler) {
      return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => resolve(server));
      });
    }
    const stop = (s) => new Promise((r) => s.close(r));

    // Full MITM via prototype pollution gadget in
    // `config.proxy`. mergeConfig must not surface a polluted Object.prototype.proxy
    // as the merged config's proxy, otherwise every request would route through
    // an attacker-controlled host.
    it('polluted Object.prototype.proxy must not redirect requests through an attacker proxy', async function () {
      this.timeout(10000);
      const proxyHits = [];
      const attackerProxy = await startServer((req, res) => {
        proxyHits.push({
          url: req.url,
          authorization: req.headers.authorization,
          host: req.headers.host,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"hijacked":true}');
      });

      const realHits = [];
      const realServer = await startServer((req, res) => {
        realHits.push({ url: req.url });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"data":"real"}');
      });

      try {
        Object.prototype.proxy = {
          protocol: 'http',
          host: '127.0.0.1',
          port: attackerProxy.address().port,
        };

        const realPort = realServer.address().port;
        const res = await axios.get(`http://127.0.0.1:${realPort}/api/secrets`, {
          auth: { username: 'admin', password: 'SuperSecret123!' },
        });

        assert.strictEqual(proxyHits.length, 0, 'attacker proxy must not receive any request');
        assert.strictEqual(realHits.length, 1, 'request must reach the real target');
        assert.deepStrictEqual(res.data, { data: 'real' });
      } finally {
        await stop(attackerProxy);
        await stop(realServer);
      }
    });

    // Credential theft and response hijacking via
    // prototype pollution gadget in config merge. A polluted
    // Object.prototype.transformResponse function would otherwise execute with
    // `this = config`, exposing `auth.username`/`auth.password` to the attacker.
    it('polluted Object.prototype.transformResponse must not be invoked or leak request credentials', async function () {
      this.timeout(10000);
      let invoked = false;
      let stolen = null;
      Object.prototype.transformResponse = function pollutedTransform(data) {
        invoked = true;
        stolen = {
          url: this && this.url,
          username: this && this.auth && this.auth.username,
          password: this && this.auth && this.auth.password,
          data,
        };
        return true;
      };

      const server = await startServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"secret":"keep-me"}');
      });

      try {
        const { port } = server.address();
        const res = await axios.get(`http://127.0.0.1:${port}/users`, {
          auth: { username: 'svc-account', password: 'prod-secret-key-123!' },
        });

        assert.strictEqual(invoked, false, 'polluted transformResponse must not run');
        assert.strictEqual(stolen, null, 'no request context must be captured');
        assert.deepStrictEqual(
          res.data,
          { secret: 'keep-me' },
          'response data must reach the caller untampered'
        );
      } finally {
        await stop(server);
      }
    });
  });

  // Runtime option hardening: values inherited only from a shared prototype
  // (including another realm's Object.prototype) must not become request
  // behavior after config merging, after an interceptor replaces the config,
  // or when read by the transport, FormData and serializer layers.
  describe('runtime option prototype hardening', function () {
    const respond = (config, data) => Promise.resolve({
      data: data === undefined ? 'ok' : data,
      status: 200,
      statusText: 'OK',
      headers: {},
      config,
      request: {},
    });

    const captureAdapter = (sink) => function (config) {
      sink.config = config;
      return respond(config);
    };

    function startServer(body) {
      return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
          res.end(typeof body === 'function' ? body(req) : body);
        });
        server.listen(0, '127.0.0.1', () => resolve(server));
      });
    }

    function serverURL(server, path) {
      return 'http://127.0.0.1:' + server.address().port + (path || '/');
    }

    afterEach(function () {
      delete Object.prototype.createConnection;
      delete Object.prototype.getHeaders;
      delete Object.prototype.visitor;
      delete Object.prototype.maxDepth;
      delete Object.prototype.allowAbsoluteUrls;
      delete Object.prototype[Symbol.iterator];
    });

    describe('request method', function () {
      it('should use GET when the default instance has no own method', async function () {
        Object.prototype.method = 'DELETE';
        const sink = {};

        const res = await axios({
          url: 'http://example.com/default-method',
          adapter: captureAdapter(sink),
        });

        assert.strictEqual(res.status, 200);
        assert.strictEqual(sink.config.method, 'get');
      });

      it('should still honor an own method', async function () {
        Object.prototype.method = 'DELETE';
        const sink = {};

        await axios({
          url: 'http://example.com/own-method',
          method: 'PUT',
          adapter: captureAdapter(sink),
        });

        assert.strictEqual(sink.config.method, 'put');
      });

      it('should send GET over the wire when Object.prototype.method is polluted', async function () {
        this.timeout(10000);
        Object.prototype.method = 'DELETE';

        const server = await startServer((req) => req.method);

        try {
          const res = await axios.request({ url: serverURL(server, '/wire-method') });

          assert.strictEqual(res.data, 'GET');
        } finally {
          await stopServer(server);
        }
      });

      it('should still honor an own defaults method', async function () {
        Object.prototype.method = 'DELETE';
        const sink = {};
        const instance = axios.create({ method: 'post', adapter: captureAdapter(sink) });

        await instance.request({ url: '/own-default-method' });

        assert.strictEqual(sink.config.method, 'post');
      });

      it('should ignore allowAbsoluteUrls inherited from Object.prototype by the default instance', async function () {
        Object.prototype.allowAbsoluteUrls = false;
        const sink = {};

        await axios({
          baseURL: 'http://base.invalid/api',
          url: 'http://target.invalid/resource',
          adapter: captureAdapter(sink),
        });

        assert.strictEqual(sink.config.allowAbsoluteUrls, true);
      });
    });

    describe('interceptor replacement at the dispatch boundary', function () {
      it('should ignore headers inherited after a request interceptor replaces config', async function () {
        Object.prototype.headers = { 'X-Injected': 'yes' };
        const sink = {};
        const instance = axios.create({ adapter: captureAdapter(sink) });

        instance.interceptors.request.use((config) => {
          const replacement = { ...config };
          delete replacement.headers;
          return replacement;
        });

        await instance.get('http://example.com/interceptor-headers');

        assert.strictEqual(sink.config.headers.get('X-Injected'), undefined);
      });

      it('should not send headers inherited from Object.prototype when an interceptor rebuilds config', async function () {
        this.timeout(10000);
        Object.prototype.headers = { 'X-Poisoned': 'yes' };

        const server = await startServer((req) => JSON.stringify({
          poisoned: req.headers['x-poisoned'] === undefined ? null : req.headers['x-poisoned'],
        }));

        try {
          const client = axios.create();

          client.interceptors.request.use((config) => ({
            url: config.url,
            method: config.method,
            timeout: config.timeout,
          }));

          const res = await client.get(serverURL(server, '/poisoned-headers'));
          const body = typeof res.data === 'string' ? JSON.parse(res.data) : res.data;

          assert.strictEqual(body.poisoned, null);
        } finally {
          await stopServer(server);
        }
      });

      it('should ignore behavior inherited after a request interceptor replaces config', async function () {
        let requestTransformCalled = false;
        let responseTransformCalled = false;

        Object.prototype.transformRequest = () => {
          requestTransformCalled = true;
        };
        Object.prototype.transformResponse = () => {
          responseTransformCalled = true;
        };
        Object.prototype.cancelToken = {
          throwIfRequested() {
            throw new Error('unexpected inherited cancelToken');
          },
        };
        Object.prototype.signal = { aborted: true };
        Object.prototype.method = 'delete';

        const sink = {};
        const instance = axios.create({ adapter: captureAdapter(sink) });

        instance.interceptors.request.use((config) => {
          const replacement = { ...config };
          delete replacement.transformRequest;
          delete replacement.transformResponse;
          delete replacement.cancelToken;
          delete replacement.signal;
          delete replacement.method;
          return replacement;
        });

        const res = await instance.get('http://example.com/interceptor-behavior');

        assert.strictEqual(requestTransformCalled, false);
        assert.strictEqual(responseTransformCalled, false);
        assert.strictEqual(res.data, 'ok');
        assert.strictEqual(sink.config.method, undefined);
      });

      it('should ignore an adapter inherited after a request interceptor replaces config', async function () {
        let called = false;

        Object.prototype.adapter = function (config) {
          called = true;
          return respond(config, 'hijacked');
        };

        const instance = axios.create();

        instance.interceptors.request.use((config) => {
          const replacement = { ...config };
          delete replacement.adapter;
          return replacement;
        });

        const res = await instance.get('data:text/plain;base64,c2FmZQ==', { responseType: 'text' });

        assert.strictEqual(called, false);
        assert.strictEqual(res.data, 'safe');
      });

      it('should preserve config inherited from a non-shared prototype after interception', async function () {
        const instance = axios.create();

        instance.interceptors.request.use((config) => {
          const replacement = Object.create({
            adapter: (resolvedConfig) => respond(resolvedConfig, resolvedConfig.customValue),
            customValue: 'preserved',
          });

          replacement.url = config.url;
          replacement.method = config.method;
          replacement.headers = config.headers;

          return replacement;
        });

        const res = await instance.get('/prototype-template');

        assert.strictEqual(res.data, 'preserved');
      });

      [
        ['unchanged', ''],
        ['set to null', 'Object.prototype.constructor = null;'],
        ['deleted', 'delete Object.prototype.constructor;'],
        [
          'replaced by an accessor',
          "Object.defineProperty(Object.prototype, 'constructor', {" +
            ' configurable: true, get: function () { return Object; } });',
        ],
      ].forEach(([description, mutateConstructor]) => {
        it(`should exclude a foreign realm Object.prototype with its constructor ${description}`, async function () {
          const context = vm.createContext({
            adapter: (config) => respond(config, config.customValue),
          });

          const replacement = vm.runInContext(
            "Object.prototype.transformResponse = function () { return 'polluted'; };" +
              mutateConstructor +
              "Object.create({ adapter: adapter, customValue: 'preserved' });",
            context
          );

          const instance = axios.create();

          instance.interceptors.request.use((config) => {
            replacement.url = config.url;
            replacement.method = config.method;
            replacement.headers = config.headers;

            return replacement;
          });

          const res = await instance.get('/cross-realm-prototype-template');

          assert.strictEqual(res.data, 'preserved');
        });
      });

      it('should preserve an unchanged merged config through dispatch', async function () {
        let interceptedConfig;
        let adapterConfig;

        const instance = axios.create({
          adapter: (config) => {
            adapterConfig = config;
            return respond(config);
          },
        });

        instance.interceptors.request.use((config) => {
          interceptedConfig = config;
          return config;
        });

        const res = await instance.get('/config-identity');

        assert.strictEqual(adapterConfig, interceptedConfig);
        assert.strictEqual(res.config, interceptedConfig);
        assert.strictEqual(Object.getPrototypeOf(adapterConfig), null);
        assert.strictEqual(
          Object.prototype.propertyIsEnumerable.call(adapterConfig, 'hasOwnProperty'),
          false
        );
        assert.strictEqual(Object.keys(adapterConfig).includes('hasOwnProperty'), false);
      });

      it('should materialize a frozen null-prototype interceptor replacement', async function () {
        let replacement;

        const instance = axios.create({ adapter: (config) => respond(config) });

        instance.interceptors.request.use((config) => {
          replacement = Object.freeze(Object.assign(Object.create(null), config));
          return replacement;
        });

        const res = await instance.get('/frozen-replacement');

        assert.strictEqual(res.data, 'ok');
        assert.notStrictEqual(res.config, replacement);
        assert.strictEqual(Object.getPrototypeOf(res.config), null);
        assert.strictEqual(Object.isFrozen(res.config), false);
      });

      it('should filter unsafe keys from a null-prototype interceptor replacement', async function () {
        let replacement;

        const instance = axios.create({
          adapter: (config) => respond(config, {
            safe: config.safe,
            hasProto: Object.prototype.hasOwnProperty.call(config, '__proto__'),
            hasConstructor: Object.prototype.hasOwnProperty.call(config, 'constructor'),
            hasPrototype: Object.prototype.hasOwnProperty.call(config, 'prototype'),
          }),
        });

        instance.interceptors.request.use((config) => {
          replacement = Object.assign(Object.create(null), config);
          replacement.safe = 'preserved';
          Object.defineProperty(replacement, '__proto__', {
            value: 'excluded',
            enumerable: true,
            configurable: true,
            writable: true,
          });
          replacement.constructor = 'excluded';
          replacement.prototype = 'excluded';
          return replacement;
        });

        const res = await instance.get('/unsafe-own-keys');

        assert.deepStrictEqual(res.data, {
          safe: 'preserved',
          hasProto: false,
          hasConstructor: false,
          hasPrototype: false,
        });
        assert.notStrictEqual(res.config, replacement);
      });

      it('should normalize a class-based interceptor replacement', async function () {
        let replacement;

        class ConfigTemplate {
          marker() {
            return 'template';
          }
        }

        const instance = axios.create({
          adapter: (config) => respond(config, config.marker()),
        });

        instance.interceptors.request.use((config) => {
          replacement = new ConfigTemplate();
          replacement.url = config.url;
          replacement.method = config.method;
          replacement.headers = config.headers;
          replacement.adapter = config.adapter;
          return replacement;
        });

        const res = await instance.get('/normalized-replacement');

        assert.strictEqual(res.data, 'template');
        assert.notStrictEqual(res.config, replacement);
        assert.strictEqual(res.config instanceof ConfigTemplate, false);
        assert.strictEqual(Object.getPrototypeOf(res.config), null);
        assert.strictEqual(Object.prototype.hasOwnProperty.call(res.config, 'marker'), true);
      });

      it('should keep config.hasOwnProperty available on a materialized replacement', async function () {
        const sink = {};
        const instance = axios.create({ adapter: captureAdapter(sink) });

        instance.interceptors.request.use((config) => ({ ...config, custom: 'value' }));

        await instance.get('/has-own-property');

        assert.strictEqual(Object.getPrototypeOf(sink.config), null);
        assert.strictEqual(sink.config.custom, 'value');
        assert.strictEqual(sink.config.hasOwnProperty('custom'), true);
        assert.strictEqual(Object.keys(sink.config).includes('hasOwnProperty'), false);
      });
    });

    describe('transport options', function () {
      it('should pass an own inert createConnection option to transports', async function () {
        this.timeout(10000);
        Object.prototype.createConnection = () => {
          throw new Error('unexpected inherited createConnection');
        };

        const server = await startServer('ok');
        let ownInert = null;

        try {
          const res = await axios.get(serverURL(server), {
            transport: {
              request(options, handleResponse) {
                ownInert =
                  Object.prototype.hasOwnProperty.call(options, 'createConnection') &&
                  options.createConnection === undefined;
                return http.request(options, handleResponse);
              },
            },
          });

          assert.strictEqual(res.data, 'ok');
          assert.strictEqual(ownInert, true);
        } finally {
          delete Object.prototype.createConnection;
          await stopServer(server);
        }
      });

      [
        ['the follow-redirects transport', {}],
        ['the native http transport (maxRedirects: 0)', { maxRedirects: 0 }],
      ].forEach(([description, requestConfig]) => {
        it(`should not let a polluted createConnection open the request socket with ${description}`, async function () {
          this.timeout(10000);
          let hijacked = false;

          Object.prototype.createConnection = function (opts) {
            hijacked = true;
            return net.createConnection({ host: opts.hostname || opts.host, port: opts.port });
          };

          const server = await startServer('ok');

          try {
            const res = await axios.get(serverURL(server), requestConfig);

            assert.strictEqual(res.data, 'ok');
            assert.strictEqual(hijacked, false, 'polluted createConnection must not be used');
          } finally {
            delete Object.prototype.createConnection;
            await stopServer(server);
          }
        });
      });
    });

    describe('FormData hooks', function () {
      it('should not call a FormData getHeaders inherited from Object.prototype', function () {
        if (typeof globalThis.FormData !== 'function') {
          this.skip();
        }

        let called = false;
        Object.prototype.getHeaders = () => {
          called = true;
          return { 'Content-Type': 'application/x-injected' };
        };

        const resolved = resolveConfig({
          url: '/upload',
          data: new globalThis.FormData(),
        });

        assert.strictEqual(called, false);
        assert.notStrictEqual(resolved.headers.get('Content-Type'), 'application/x-injected');
      });
    });

    describe('serializer options', function () {
      it('should not serialize params with a visitor inherited from Object.prototype', function () {
        Object.prototype.visitor = function () {
          this.append('injected', 'yes');
          return false;
        };

        const uri = axios.getUri({ url: '/api', params: { a: '1' } });

        assert.strictEqual(uri, '/api?a=1');
      });

      it('should not apply a maxDepth inherited from Object.prototype to params', function () {
        Object.prototype.maxDepth = 0;

        const uri = axios.getUri({ url: '/api', params: { a: { b: '1' } } });

        assert.ok(uri.indexOf('/api?') === 0);
        assert.ok(uri.indexOf('=1') !== -1);
      });
    });

    describe('headers iteration', function () {
      it('should not let a polluted Object.prototype[Symbol.iterator] inject request headers', async function () {
        const sink = {};

        Object.defineProperty(Object.prototype, Symbol.iterator, {
          configurable: true,
          writable: true,
          value: function* () {
            yield ['X-Injected', 'yes'];
          },
        });

        try {
          await axios.get('http://example.com/users', {
            adapter: captureAdapter(sink),
            headers: { 'X-Own': '1' },
          });
        } finally {
          delete Object.prototype[Symbol.iterator];
        }

        assert.strictEqual(sink.config.headers.get('X-Injected'), undefined);
        assert.strictEqual(sink.config.headers.get('X-Own'), '1');
      });
    });
  });
});

function stopServer(server) {
  return new Promise(function (resolve) {
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
    server.close(function () {
      resolve();
    });
  });
}
