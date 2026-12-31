// Cross-check: our Python aggregate3Value/aggregate3/tryAggregate encoding vs viem's.
const { encodeFunctionData, decodeFunctionData } = require('viem');
const { execFileSync } = require('child_process');

const ABI = [
  { name: 'aggregate3Value', type: 'function', stateMutability: 'payable',
    inputs: [{ name: 'calls', type: 'tuple[]', components: [
      { name: 'target', type: 'address' },
      { name: 'allowFailure', type: 'bool' },
      { name: 'value', type: 'uint256' },
      { name: 'callData', type: 'bytes' }] }],
    outputs: [{ name: 'returnData', type: 'tuple[]', components: [
      { name: 'success', type: 'bool' }, { name: 'returnData', type: 'bytes' }] }] },
  { name: 'aggregate3', type: 'function',
    inputs: [{ name: 'calls', type: 'tuple[]', components: [
      { name: 'target', type: 'address' },
      { name: 'allowFailure', type: 'bool' },
      { name: 'callData', type: 'bytes' }] }],
    outputs: [{ name: 'returnData', type: 'tuple[]', components: [
      { name: 'success', type: 'bool' }, { name: 'returnData', type: 'bytes' }] }] },
  { name: 'tryAggregate', type: 'function',
    inputs: [{ name: 'requireSuccess', type: 'bool' },
             { name: 'calls', type: 'tuple[]', components: [
      { name: 'target', type: 'address' }, { name: 'callData', type: 'bytes' }] }],
    outputs: [{ name: 'returnData', type: 'tuple[]', components: [
      { name: 'success', type: 'bool' }, { name: 'returnData', type: 'bytes' }] }] },
];

const approve = '0x095ea7b3' + '000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045'
  + '0000000000000000000000000000000000000000000000000000000000000001';
const A1 = '0xd8da6bf26964af9d7eed9e03e53415d37aa96045';
const A2 = '0x00000000000000000000000000000000000000a4';

const batches = {
  aggregate3Value: {
    fn: 'aggregate3Value',
    args: [[
      { target: A1, allowFailure: false, value: 0n, callData: approve },
      { target: A2, allowFailure: true, value: 12345n, callData: '0x' },
    ]],
    ourArgs: { entry: 'aggregate3Value', value: '12345', calls: [
      { target: A1, allowFailure: false, value: 0, callData: approve },
      { target: A2, allowFailure: true, value: 12345, callData: '0x' } ] },
  },
  aggregate3: {
    fn: 'aggregate3',
    args: [[
      { target: A1, allowFailure: false, callData: approve },
      { target: A2, allowFailure: true, callData: '0x' },
    ]],
    ourArgs: { entry: 'aggregate3', value: '0', calls: [
      { target: A1, allowFailure: false, value: 0, callData: approve },
      { target: A2, allowFailure: true, value: 0, callData: '0x' } ] },
  },
  tryAggregate: {
    fn: 'tryAggregate',
    args: [true, [
      { target: A1, callData: approve },
      { target: A2, callData: '0x' },
    ]],
    ourArgs: { entry: 'tryAggregate', value: '0', calls: [
      { target: A1, allowFailure: true, value: 0, callData: approve },
      { target: A2, allowFailure: true, value: 0, callData: '0x' } ] },
  },
};

let fail = 0;
for (const [name, b] of Object.entries(batches)) {
  const theirs = encodeFunctionData({ abi: ABI, functionName: b.fn, args: b.args });
  const ours = execFileSync('python3', ['/root/github-profile/repos/multicall-builder/multicall_builder.py',
    'encode', '-', '--json', '--value', b.ourArgs.value, '--entry', b.ourArgs.entry],
    { input: JSON.stringify({ calls: b.ourArgs.calls }), encoding: 'utf8' });
  const ourData = JSON.parse(ours).data;
  if (ourData.toLowerCase() !== theirs.toLowerCase()) {
    console.log(`MISMATCH ${name}`);
    console.log('  ours  ', ourData);
    console.log('  viem  ', theirs);
    fail++;
  } else {
    console.log(`match ${name}  ${theirs.slice(0, 42)}...  (${(theirs.length-2)/2} bytes)`);
  }
  // decode theirs with viem and compare against our decode
  const back = decodeFunctionData({ abi: ABI, data: theirs });
  const ourDec = JSON.parse(execFileSync('python3', ['/root/github-profile/repos/multicall-builder/multicall_builder.py',
    'decode', theirs, '--json'], { encoding: 'utf8' }));
  if (ourDec.calls.length !== back.args[back.args.length-1].length) {
    console.log(`MISMATCH decode count ${name}`); fail++;
  } else {
    console.log(`  decode ok (${ourDec.calls.length} calls, entry ${ourDec.entry})`);
  }
}
process.exit(fail ? 1 : 0);
