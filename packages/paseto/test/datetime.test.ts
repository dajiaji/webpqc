import { assertEquals } from "@std/assert";
import { describe, it } from "@std/testing/bdd";

import { secondsOf } from "../src/claims/datetime.ts";

// DateTime: what "exp", "nbf" and "iat" of the claims have to be.

describe("secondsOf", () => {
  it("should read a DateTime in UTC", () => {
    const cases: [string, number][] = [
      ["1970-01-01T00:00:00Z", 0],
      ["1970-01-01T00:00:01Z", 1],
      ["1969-12-31T23:59:59Z", -1],
      ["2000-01-01T00:00:00Z", 946684800],
      ["2039-01-01T00:00:00Z", 2177452800],
      // After the year 2038, which a signed integer of 32 bits ends in.
      ["2038-01-19T03:14:08Z", 2147483648],
      ["9999-12-31T23:59:59Z", 253402300799],
      ["0001-01-01T00:00:00Z", -62135596800],
      ["0000-01-01T00:00:00Z", -62167219200],
      // Not a year of the 20th century.
      ["0099-12-31T23:59:59Z", -59011459201],
    ];
    for (const [value, seconds] of cases) {
      assertEquals(secondsOf(value), seconds, value);
      // As the runtime reads the years which it can.
      if (!value.startsWith("00")) {
        assertEquals(secondsOf(value), Date.parse(value) / 1000, value);
      }
    }
  });

  it("should read an offset", () => {
    const cases: [string, string][] = [
      ["2039-01-01T09:00:00+09:00", "2039-01-01T00:00:00Z"],
      ["2038-12-31T19:00:00-05:00", "2039-01-01T00:00:00Z"],
      ["2039-01-01T05:30:00+05:30", "2039-01-01T00:00:00Z"],
      ["2039-01-01T00:00:00+00:00", "2039-01-01T00:00:00Z"],
      ["2039-01-01T00:00:00-00:00", "2039-01-01T00:00:00Z"],
      ["2039-01-01T23:59:00+23:59", "2039-01-01T00:00:00Z"],
      ["2038-12-31T00:01:00-23:59", "2039-01-01T00:00:00Z"],
      // The example of RFC 3339, Section 5.8.
      ["1996-12-19T16:39:57-08:00", "1996-12-20T00:39:57Z"],
    ];
    for (const [value, utc] of cases) {
      assertEquals(secondsOf(value), secondsOf(utc), value);
      assertEquals(secondsOf(value), Date.parse(utc) / 1000, value);
    }
  });

  it("should read a fraction of a second", () => {
    assertEquals(secondsOf("2039-01-01T00:00:00.5Z"), 2177452800.5);
    assertEquals(secondsOf("2039-01-01T00:00:00.000Z"), 2177452800);
    assertEquals(secondsOf("2039-01-01T00:00:00.999Z"), 2177452800.999);
    assertEquals(secondsOf("2039-01-01T00:00:00.25+09:00"), 2177420400.25);
    assertEquals(secondsOf("1970-01-01T00:00:00.125Z"), 0.125);
    // The examples of RFC 3339, Section 5.8.
    assertEquals(secondsOf("1985-04-12T23:20:50.52Z"), 482196050.52);
    // Of any number of digits: less than a second.
    const long = secondsOf(`2039-01-01T00:00:00.${"9".repeat(40)}Z`)!;
    assertEquals(long >= 2177452800 && long <= 2177452801, true);
  });

  it("should read the last day of each month", () => {
    const days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    days.forEach((last, i) => {
      const month = String(i + 1).padStart(2, "0");
      assertEquals(
        secondsOf(`2039-${month}-${last}T00:00:00Z`),
        Date.UTC(2039, i, last) / 1000,
      );
      assertEquals(secondsOf(`2039-${month}-${last + 1}T00:00:00Z`), undefined);
      assertEquals(secondsOf(`2039-${month}-00T00:00:00Z`), undefined);
    });
    // Leap years: every fourth, but of the hundreds only every fourth.
    assertEquals(
      secondsOf("2040-02-29T00:00:00Z"),
      Date.UTC(2040, 1, 29) / 1000,
    );
    assertEquals(
      secondsOf("2000-02-29T00:00:00Z"),
      Date.UTC(2000, 1, 29) / 1000,
    );
    assertEquals(secondsOf("2100-02-29T00:00:00Z"), undefined);
    assertEquals(secondsOf("2039-02-29T00:00:00Z"), undefined);
    assertEquals(secondsOf("2040-02-30T00:00:00Z"), undefined);
  });

  it("should reject what is out of range", () => {
    const values = [
      "2039-00-01T00:00:00Z",
      "2039-13-01T00:00:00Z",
      "2039-01-32T00:00:00Z",
      "2039-01-01T24:00:00Z",
      "2039-01-01T00:60:00Z",
      // A leap second.
      "2039-01-01T00:00:60Z",
      "2016-12-31T23:59:60Z",
      "2039-01-01T00:00:00+24:00",
      "2039-01-01T00:00:00+00:60",
      "2039-01-01T00:00:00-24:00",
    ];
    for (const value of values) {
      assertEquals(secondsOf(value), undefined, value);
    }
  });

  it("should reject what is not of the format", () => {
    const values = [
      "",
      "2039-01-01",
      "2039-01-01T00:00Z",
      "2039-01-01T00:00:00",
      "2039-01-01T00:00:00z",
      "2039-01-01t00:00:00Z",
      "2039-01-01 00:00:00Z",
      "2039-01-01T00:00:00 Z",
      " 2039-01-01T00:00:00Z",
      "2039-01-01T00:00:00Z ",
      "2039-01-01T00:00:00Z\n",
      "2039-1-1T00:00:00Z",
      "39-01-01T00:00:00Z",
      "12039-01-01T00:00:00Z",
      "+2039-01-01T00:00:00Z",
      "-2039-01-01T00:00:00Z",
      "2039-01-01T0:00:00Z",
      "2039-01-01T00:00:00.Z",
      "2039-01-01T00:00:00,5Z",
      "2039-01-01T00:00:00+0900",
      "2039-01-01T00:00:00+09",
      "2039-01-01T00:00:00+9:00",
      "2039-01-01T00:00:00+09:00Z",
      "2039-01-01T00:00:00Z+09:00",
      "2039-01-01T00:00:00UTC",
      "2039/01/01T00:00:00Z",
      "20390101T000000Z",
      "2039-W01-1T00:00:00Z",
      "Sat, 01 Jan 2039 00:00:00 GMT",
      "2177452800",
      // Digits which are not the ones of ASCII.
      "２０３９-01-01T00:00:00Z",
      "2039-01-01T00:00:0٠Z",
    ];
    for (const value of values) {
      assertEquals(secondsOf(value), undefined, value);
    }
  });

  it("should reject what is not a string", () => {
    const values: unknown[] = [
      undefined,
      null,
      2177452800,
      0,
      true,
      new Date("2039-01-01T00:00:00Z"),
      ["2039-01-01T00:00:00Z"],
      { toString: () => "2039-01-01T00:00:00Z" },
      new String("2039-01-01T00:00:00Z"),
    ];
    for (const value of values) {
      assertEquals(secondsOf(value), undefined);
    }
  });
});
