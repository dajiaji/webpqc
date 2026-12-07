import { testServer } from "../../server.js";

export default {
  port: 3007,
  async fetch(request) {
    return await testServer(request);
  },
};
