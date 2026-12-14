"use strict";

import assert from "assert";
import http from "http";
import stream from "stream";
import { EventEmitter } from "events";
import utils from "../../../lib/utils.js";
import mergeConfig from "../../../lib/core/mergeConfig.js";
import defaults from "../../../lib/defaults/index.js";
import AxiosHeaders from "../../../lib/core/AxiosHeaders.js";
import httpAdapter from "../../../lib/adapters/http.js";
import axios from "../../../index.js";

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
