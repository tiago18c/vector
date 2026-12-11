import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  WINTERNITZ,
  VECTOR_HEADER_LEN,
  createInitializeWinternitz,
  createPassthroughInstruction,
  createCloseSubinstruction,
  findVectorPda,
  createAdvanceInstructions,
  advanceMessage,
} from "../src/index.js";

test("Winternitz account and rotation message match Rust", () => {
  // Shared with tests/winternitz.rs.
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const identity = publicKey;
  const receiver = new PublicKey(new Uint8Array(32).fill(9));
  const [pda, bump] = findVectorPda(WINTERNITZ, identity);
  expect(pda.toString()).toBe("7dcNAbw3hP2tyZyAUb937siZBvGaXZfeMVWaYjUgWSvM");
  expect(bump).toBe(253);
  expect(VECTOR_HEADER_LEN + identity.length).toBe(112 + 41);

  const initialize = createInitializeWinternitz(receiver, publicKey);
  expect(initialize.keys[1].pubkey.toString()).toBe(pda.toString());
  expect(Array.from(initialize.data)).toEqual([2, ...identity]);

  const nextKey = new Uint8Array(41).fill(7);
  const passthrough = createPassthroughInstruction([{ scheme: WINTERNITZ, identity }], [
    createCloseSubinstruction(WINTERNITZ, identity, receiver),
  ]);
  const nonce = new Uint8Array(32).fill(255);
  const message = advanceMessage([{ scheme: WINTERNITZ, identity, nextKey, nonce }], [], [passthrough]);
  expect(Buffer.from(message).toString("hex")).toBe(
    "54ae91a66d18e0807f404d84e5f9d54f68b1234e09b0285b719c400d85b7e522"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const signature = new Uint8Array(849).fill(5);
  const [verify, advance] = createAdvanceInstructions(message, [{ scheme: WINTERNITZ, identity, nextKey, signature }]);
  expect(verify.programId.equals(WINTERNITZ)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([pda, new PublicKey(message)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: pda, isSigner: false, isWritable: true });
  expect(
    createAdvanceInstructions(message, [{ scheme: WINTERNITZ, identity, nextKey, signature }], 77n)[1].data.subarray(1)
  ).toEqual(Uint8Array.of(77, 0, 0, 0, 0, 0, 0, 0));

});
