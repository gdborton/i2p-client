import { describe, it, expect } from "vitest";
import { parseMessage } from "../../../../src/clients/sam/sam-utils";

describe("sam-utils", () => {
  const validDestinationString =
    "FZXihmfpNJ02ptyoTslIPaOfWFyBdr7wx7hzBPxlIYQVleKGZ-k0nTam3KhOyUg9o59YXIF2vvDHuHME~GUhhBWV4oZn6TSdNqbcqE7JSD2jn1hcgXa-8Me4cwT8ZSGEFZXihmfpNJ02ptyoTslIPaOfWFyBdr7wx7hzBPxlIYQVleKGZ-k0nTam3KhOyUg9o59YXIF2vvDHuHME~GUhhBWV4oZn6TSdNqbcqE7JSD2jn1hcgXa-8Me4cwT8ZSGEFZXihmfpNJ02ptyoTslIPaOfWFyBdr7wx7hzBPxlIYQVleKGZ-k0nTam3KhOyUg9o59YXIF2vvDHuHME~GUhhBWV4oZn6TSdNqbcqE7JSD2jn1hcgXa-8Me4cwT8ZSGEFZXihmfpNJ02ptyoTslIPaOfWFyBdr7wx7hzBPxlIYQVleKGZ-k0nTam3KhOyUg9o59YXIF2vvDHuHME~GUhhI~Tgvro2isW1Os3c7fwHUqk7tU7i6yd5yZkCYaOIlKlBQAEAAcAAA==";
  const fakePrivKey = "XXXXXXXXXXXXXXXX";
  describe("parseMessage", () => {
    it("parsed DEST REPLY with valid DEST and PRIV fields", () => {
      expect(
        parseMessage(
          `DEST REPLY PUB=${validDestinationString} PRIV=${fakePrivKey}`,
        ),
      ).toEqual({
        args: {
          PRIV: fakePrivKey,
          PUB: validDestinationString,
        },
        type: "DEST REPLY",
      });
    });

    it('should parse HELLO REPLY with RESULT="OK"', () => {
      expect(parseMessage("HELLO REPLY RESULT=OK VERSION=3.1")).toEqual({
        args: {
          RESULT: "OK",
          VERSION: "3.1",
        },
        type: "HELLO REPLY",
      });
    });

    it("should parse PING messages", () => {
      // this message was pulled from GH CI run, the spec mentions that PING can be sent with arbitrary text after it
      expect(parseMessage("PING 1769892072538")).toEqual({
        type: "PING",
        args: {
          REMAINDER: "1769892072538",
        },
      });
    });

    it("should parse results ok", () => {
      expect(
        parseMessage(
          `SESSION STATUS RESULT=OK ID="b2-torrent-STREAM-191040" MESSAGE="ADD b2-torrent-STREAM-191040"\n`,
        ),
      ).toEqual({
        args: {
          ID: "b2-torrent-STREAM-191040",
          MESSAGE: "ADD b2-torrent-STREAM-191040",
          RESULT: "OK",
        },
        type: "SESSION STATUS",
      });
    });

    it("should parse escaped quotes and backslashes in quoted values", () => {
      expect(
        parseMessage(
          'SESSION STATUS RESULT=I2P_ERROR MESSAGE="bad \\"key\\" C:\\\\path"',
        ),
      ).toEqual({
        args: {
          MESSAGE: 'bad "key" C:\\path',
          RESULT: "I2P_ERROR",
        },
        type: "SESSION STATUS",
      });
    });

    it("keeps non-SAM backslash sequences literal", () => {
      expect(
        parseMessage(
          'SESSION STATUS RESULT=I2P_ERROR MESSAGE="line\\nnext"',
        ),
      ).toEqual({
        args: {
          MESSAGE: "line\\nnext",
          RESULT: "I2P_ERROR",
        },
        type: "SESSION STATUS",
      });
    });
  });
});
