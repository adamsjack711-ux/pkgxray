"use strict";
// Private exact values only; no Rust evaluation or host-sized integer inference.
const TYPES=Object.freeze(["i32","u32","i64","u64","i128","u128"]);
const MAX_LITERAL_CHARS=256;
function fail(code){const error=new Error(code);error.rustFlowCode=code;throw error;}
function parseIntegerLiteral(raw,negative=false){
 if(typeof raw!=="string")fail("unsupported-integer-literal");
 if(raw.length>MAX_LITERAL_CHARS)fail("integer-literal-budget");
 const type=TYPES.find(type=>raw.endsWith(type));if(!type)fail("unsupported-integer-type");
 const digits=raw.slice(0,-type.length);let body=digits,radix=10,prefix="";
 if(digits.startsWith("0x")){body=digits.slice(2);radix=16;prefix="0x";}
 else if(digits.startsWith("0o")){body=digits.slice(2);radix=8;prefix="0o";}
 else if(digits.startsWith("0b")){body=digits.slice(2);radix=2;prefix="0b";}
 const valid=radix===16?/^[0-9a-fA-F_]+$/:radix===8?/^[0-7_]+$/:radix===2?/^[01_]+$/:/^[0-9][0-9_]*$/;
 if(!valid.test(body)||!body.replace(/_/g,""))fail("unsupported-integer-literal");
 if(negative&&type[0]!=="i")fail("unsupported-integer-negation");
 // All input is length/radix checked before BigInt; values never escape as BigInt.
 const magnitude=BigInt(prefix+body.replace(/_/g,"")),value=negative?-magnitude:magnitude,bits=BigInt(type.slice(1));
 const minimum=type[0]==="i"?-(1n<<(bits-1n)):0n,maximum=type[0]==="i"?(1n<<(bits-1n))-1n:(1n<<bits)-1n;
 if(value<minimum||value>maximum)fail("integer-overflow");
 return{type,value:value.toString()};
}
module.exports={TYPES,MAX_LITERAL_CHARS,parseIntegerLiteral};
