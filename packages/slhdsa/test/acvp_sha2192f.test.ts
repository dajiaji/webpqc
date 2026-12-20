import { describeAcvp } from "./acvp.ts";

// One signature for each test group. See describeAcvp().
describeAcvp("SLH-DSA-SHA2-192f", { sigGen: 4 });
