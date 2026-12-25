import 
{ 
    describe, 
    test, 
    expect 
} 
    from 'vitest';
import objectHash, { objectStringify, Hasher, objectHashBytes, StreamingHash, type BitLength, type Encoding } from '../hash';
import 
{ 
    bytesToHex,
    bytesToBase36, 
    bytesToBase62,
    bytesToBase64,
    bytesToBase64Url,
    encodeBytes,
    validateBitLength
} 
    from '../alg/base';
import * as crypto from 'crypto';
import * as vm from 'node:vm';
import { execFileSync } from 'child_process';
import Cyrb64Hash from '../alg/cyrb64';
import MurmurHash3 from '../alg/murmur3';
import Sha256Hash from '../alg/sha256';


describe( 'object-hash tests', () =>
{
    test( 'should hash primitive values and match expected types', () =>
    {
        expect( objectHash( null )).toBe( objectHash( null ));
        expect( objectHash( undefined )).toBe( objectHash( undefined ));
        expect( objectHash( 123 )).toBe( objectHash( 123 ));
        expect( objectHash( 'string' )).toBe( objectHash( 'string' ));
        expect( objectHash( true )).toBe( objectHash( true ));
    });

    test( 'should distinguish NaN, Infinity, -Infinity, and null', () =>
    {
        expect( objectHash( NaN )).not.toBe( objectHash( null ));
        expect( objectHash( Infinity )).not.toBe( objectHash( null ));
        expect( objectHash( -Infinity )).not.toBe( objectHash( null ));
        expect( objectHash( NaN )).not.toBe( objectHash( Infinity ));
        expect( objectHash( Infinity )).not.toBe( objectHash( -Infinity ));

        expect( objectStringify( NaN )).toBe( 'NaN' );
        expect( objectStringify( Infinity )).toBe( 'Infinity' );
        expect( objectStringify( -Infinity )).toBe( '-Infinity' );
    });

    test( 'should hash simple objects deterministically regardless of key order', () =>
    {
        const obj1 = { a : 1, b : 2 };
        const obj2 = { b : 2, a : 1 };

        expect( objectHash( obj1 )).toBe( objectHash( obj2 ));

        const threeA = { a : 1, b : 2, c : 3 };
        const threeB = { c : 3, b : 2, a : 1 };
        const threeC = { a : 1, c : 3, b : 2 };
        const threeD = { b : 2, a : 1, c : 3 };

        expect( objectStringify( threeA )).toBe( objectStringify( threeB ));
        expect( objectStringify( threeA )).toBe( objectStringify( threeC ));
        expect( objectStringify( threeA )).toBe( objectStringify( threeD ));

        const fourA = { a : 1, b : 2, c : 3, d : 4 };
        const fourB = { d : 4, b : 2, a : 1, c : 3 };

        expect( objectStringify( fourA )).toBe( objectStringify( fourB ));
        expect( objectStringify( 'x'.repeat( 60 ))).toBe( `"${ 'x'.repeat( 60 ) }"` );
    });

    test( 'should respect ignoreUndefinedProperties option', () =>
    {
        const obj1 = { a : 1, b : undefined };
        const obj2 = { a : 1 };

        expect( objectHash( obj1 )).toBe( objectHash( obj2 ));

        const obj3 = { a : 1, b : undefined };
        const hashWithUndefinedIncluded = objectHash( obj3, { ignoreUndefinedProperties : false });
        const hashWithUndefinedExcluded = objectHash( obj3, { ignoreUndefinedProperties : true });

        expect( hashWithUndefinedIncluded ).not.toBe( hashWithUndefinedExcluded );
    });

    test( 'should handle Object.create(null) without throwing and hash deterministically', () =>
    {
        const nullObj1 = Object.create( null );
        nullObj1.a = 1;
        nullObj1.b = 2;

        const nullObj2 = Object.create( null );
        nullObj2.b = 2;
        nullObj2.a = 1;

        expect(() => objectHash( nullObj1 )).not.toThrow();
        expect( objectHash( nullObj1 )).toBe( objectHash( nullObj2 ));
    });

    test( 'should handle Circular reference objects safely and deterministically', () =>
    {
        const circ1: any = { name : 'circular' };
        circ1.self = circ1;

        const circ2: any = { name : 'circular' };
        circ2.self = circ2;

        expect(() => objectHash( circ1 )).not.toThrow();
        expect( objectHash( circ1 )).toBe( objectHash( circ2 ));
        expect( objectStringify( circ1 )).toBe( '{"name":"circular","self":*Circular*}' );
    });

    test( 'should not treat shared object references as circular references', () =>
    {
        const shared = { x : 1 };
        const obj = { a : shared, b : shared };

        expect( objectStringify( obj )).not.toContain( '*Circular*' );
        expect( objectStringify( obj )).toBe( '{"a":{"x":1},"b":{"x":1}}' );
    });

    test( 'should handle circular Set and Map references without stack overflow', () =>
    {
        const set: any = new Set();
        set.add( set );

        expect(() => objectHash( set )).not.toThrow();
        expect( objectStringify( set )).toBe( 'Set{10:*Circular*}' );

        const map: any = new Map();
        map.set( map, map );

        expect(() => objectHash( map )).not.toThrow();
        expect( objectStringify( map )).toBe( 'Map{28:10:*Circular*=>10:*Circular*}' );
    });

    test( 'should handle Date and RegExp object types', () =>
    {
        const date1 = new Date( '2026-06-20T00:00:00.000Z' );
        const date2 = new Date( '2026-06-20T00:00:00.000Z' );
        const date3 = new Date( '2026-06-21T00:00:00.000Z' );

        expect( objectHash( date1 )).toBe( objectHash( date2 ));
        expect( objectHash( date1 )).not.toBe( objectHash( date3 ));

        const regex1 = /abc/g;
        const regex2 = /abc/g;
        const regex3 = /abc/i;

        expect( objectHash( regex1 )).toBe( objectHash( regex2 ));
        expect( objectHash( regex1 )).not.toBe( objectHash( regex3 ));
    });

    test( 'should handle BigInt, Error, URL, and boxed primitives', () =>
    {
        // BigInt tests
        const b1 = 12345678901234567890n;
        const b2 = 12345678901234567890n;
        const b3 = 98765432109876543210n;

        expect( objectHash( b1 )).toBe( objectHash( b2 ));
        expect( objectHash( b1 )).not.toBe( objectHash( b3 ));
        expect( objectStringify( b1 )).toBe( '12345678901234567890n' );

        // Error tests
        const err1 = new Error( 'something went wrong' );
        const err2 = new Error( 'something went wrong' );
        const err3 = new TypeError( 'something went wrong' );

        expect( objectHash( err1 )).toBe( objectHash( err2 ));
        expect( objectHash( err1 )).not.toBe( objectHash( err3 ));
        expect( objectStringify( err1 )).toBe( 'Error(5:Error,20:something went wrong)' );
        expect( objectStringify( err3 )).toBe( 'Error(9:TypeError,20:something went wrong)' );

        // URL tests
        const url1 = new URL( 'https://example.com/path?query=1' );
        const url2 = new URL( 'https://example.com/path?query=1' );
        const url3 = new URL( 'https://example.com/other' );

        expect( objectHash( url1 )).toBe( objectHash( url2 ));
        expect( objectHash( url1 )).not.toBe( objectHash( url3 ));
        expect( objectStringify( url1 )).toBe( 'URL(https://example.com/path?query=1)' );

        // Boxed primitive tests
        const strBox1 = new String( 'hello' );
        const strBox2 = new String( 'hello' );
        const strBox3 = new String( 'world' );

        expect( objectHash( strBox1 )).toBe( objectHash( strBox2 ));
        expect( objectHash( strBox1 )).not.toBe( objectHash( strBox3 ));
        expect( objectStringify( strBox1 )).toBe( '"hello"' );

        const numBox = new Number( 42 );
        expect( objectStringify( numBox )).toBe( '42' );

        const boolBox = new Boolean( true );
        expect( objectStringify( boolBox )).toBe( 'true' );
    });

    test( 'should hash Sets deterministically regardless of insertion order', () =>
    {
        const set1 = new Set();
        set1.add({ id : 2 });
        set1.add({ id : 1 });

        const set2 = new Set();
        set2.add({ id : 1 });
        set2.add({ id : 2 });

        expect( objectHash( set1 )).toBe( objectHash( set2 ));
    });

    test( 'should hash Maps deterministically regardless of insertion order', () =>
    {
        const map1 = new Map();
        map1.set({ id : 2 }, 'two' );
        map1.set({ id : 1 }, 'one' );

        const map2 = new Map();
        map2.set({ id : 1 }, 'one' );
        map2.set({ id : 2 }, 'two' );

        expect( objectHash( map1 )).toBe( objectHash( map2 ));
    });

    test( 'should hash and stringify Maps with different key types deterministically', () =>
    {
        const map1 = new Map<any, any>();
        map1.set( 'stringKey', 'value1' );
        map1.set( 123, 'value2' );
        map1.set({ a : 1 }, 'value3' );
        map1.set([ 1, 2 ], 'value4' );
        map1.set( new Date( '2026-06-20T00:00:00.000Z' ), 'value5' );

        const map2 = new Map<any, any>();
        map2.set( new Date( '2026-06-20T00:00:00.000Z' ), 'value5' );
        map2.set([ 1, 2 ], 'value4' );
        map2.set({ a : 1 }, 'value3' );
        map2.set( 123, 'value2' );
        map2.set( 'stringKey', 'value1' );

        expect( objectHash( map1 )).toBe( objectHash( map2 ));

        const expectedStringify = 'Map{26:11:"stringKey"=>8:"value1",39:24:2026-06-20T00:00:00.000Z=>8:"value5",17:3:123=>8:"value2",19:5:[1,2]=>8:"value4",21:7:{"a":1}=>8:"value3"}';
        expect( objectStringify( map1 )).toBe( expectedStringify );
    });

    test( 'should sort Arrays when sortArrays: true is configured', () =>
    {
        const arr1 = [ { id : 2 }, { id : 1 } ];
        const arr2 = [ { id : 1 }, { id : 2 } ];

        expect( objectHash( arr1, { sortArrays : true })).toBe( objectHash( arr2, { sortArrays : true }));
        expect( objectHash( arr1, { sortArrays : false })).not.toBe( objectHash( arr2, { sortArrays : false }));
    });

    test( 'should treat custom class instances as unique references', () =>
    {
        class CustomClass
        {
            name : string;
            constructor( name: string )
            {
                this.name = name;
            }
        }

        const inst1 = new CustomClass( 'test' );
        const inst2 = new CustomClass( 'test' );

        expect( objectHash( inst1 )).not.toBe( objectHash( inst2 ));
        expect( objectHash( inst1 )).toBe( objectHash( inst1 ));
    });

    test( 'should support custom stringify option', () =>
    {
        const obj = { name : 'John', age : 30 };
        const customStringify = ( val: any ) =>
        {
            if( val.name === 'John' )
            {
                return 'special_john';
            }

            return undefined;
        };

        const hashWithCustom = objectHash( obj, { stringify : customStringify });
        const hashWithoutCustom = objectHash( obj );

        expect( hashWithCustom ).not.toBe( hashWithoutCustom );
        expect( objectStringify( obj, { stringify : customStringify })).toBe( 'special_john' );
    });

    test( 'should support Cyrb64Hash incremental hashing', () =>
    {
        const hasher1 = new Cyrb64Hash();

        hasher1.update( 'hello' );
        hasher1.update( 'world' );

        const hasher2 = new Cyrb64Hash();

        hasher2.update( 'helloworld' );

        expect( hasher1.digest()).toStrictEqual( hasher2.digest());

        // Test updateBytes
        const hasher3 = new Cyrb64Hash();

        hasher3.updateBytes( new Uint8Array([ 104, 101, 108, 108, 111 ]));
        
        const hasher4 = new Cyrb64Hash();

        hasher4.update( 'hello' );

        expect( hasher3.digest()).toStrictEqual( hasher4.digest());
    });

    test( 'should hash Symbol values and enumerable Symbol keys on objects', () =>
    {
        const sym = Symbol( 'test' );
        const sym2 = Symbol( 'test' );
        const sym3 = Symbol( 'different' );

        // Symbol values
        expect( objectHash( sym )).toBe( objectHash( sym2 ));
        expect( objectHash( sym )).not.toBe( objectHash( sym3 ));

        // Symbol keys
        const obj1: any = {};
        obj1[sym] = 'value';
        obj1[Symbol( 'another' )] = 'another_value';

        const obj2: any = {};
        obj2[Symbol( 'another' )] = 'another_value';
        obj2[sym2] = 'value';

        expect( objectHash( obj1 )).toBe( objectHash( obj2 ));

        // Symbols are stringified properly
        expect( objectStringify( sym )).toBe( 'Symbol(4:test)' );
    });

    test( 'should hash ArrayBuffers, TypedArrays, and Buffers by content value', () =>
    {
        const buf1 = Buffer.from([ 1, 2, 3 ]);
        const buf2 = Buffer.from([ 1, 2, 3 ]);
        const buf3 = Buffer.from([ 3, 2, 1 ]);

        expect( objectHash( buf1 )).toBe( objectHash( buf2 ));
        expect( objectHash( buf1 )).not.toBe( objectHash( buf3 ));

        const arrBuf1 = new ArrayBuffer( 4 );
        const arrBuf2 = new ArrayBuffer( 4 );
        new Uint8Array( arrBuf1 ).set([ 1, 2, 3, 4 ]);
        new Uint8Array( arrBuf2 ).set([ 1, 2, 3, 4 ]);

        expect( objectHash( arrBuf1 )).toBe( objectHash( arrBuf2 ));

        const typed1 = new Uint8Array([ 1, 2, 3 ]);
        const typed2 = new Uint8Array([ 1, 2, 3 ]);
        const typed3 = new Int8Array([ 1, 2, 3 ]);

        expect( objectHash( typed1 )).toBe( objectHash( typed2 ));
        // Different types should not collapse/collide
        expect( objectHash( typed1 )).not.toBe( objectHash( typed3 ));

        // Verify stringify representation
        expect( objectStringify( typed1 )).toBe( 'Uint8Array(3:010203)' );

        const arrCollision1 = [ new Uint8Array([ 1 ]), 2 ];
        const arrCollision2 = [ new Uint8Array([ 1, 2 ]) ];
        expect( objectHash( arrCollision1 )).not.toBe( objectHash( arrCollision2 ));
        expect( objectStringify( arrCollision1 )).not.toBe( objectStringify( arrCollision2 ));

        // Check if array with undefined collides with empty array
        expect( objectHash([ undefined ])).not.toBe( objectHash([]));

        // Verify Set, Map, and sorted Array stringify representations
        const setVal = new Set([ 2, 1 ]);
        expect( objectStringify( setVal )).toBe( 'Set{1:1,1:2}' );

        const mapVal = new Map([[ 2, 'b' ], [ 1, 'a' ]]);
        expect( objectStringify( mapVal )).toBe( 'Map{10:1:1=>3:"a",10:1:2=>3:"b"}' );

        const arrVal = [ 2, 1 ];
        expect( objectStringify( arrVal, { sortArrays : true })).toBe( '[1,2]' );

        // Verify larger bit lengths for binary data to test all unrolled updateBytes loops
        expect( objectHash( buf1, { bitLength : 128 }).length ).toBe( 28 );
        expect( objectHash( buf1, { bitLength : 192 }).length ).toBe( 42 );
        expect( objectHash( buf1, { bitLength : 256 }).length ).toBe( 56 );
    });

    test( 'should hash functions by their reference identity', () =>
    {
        const fn1 = () => 'test';
        const fn2 = () => 'test';

        expect( objectHash( fn1 )).toBe( objectHash( fn1 ));
        expect( objectHash( fn1 )).not.toBe( objectHash( fn2 ));
        expect( objectStringify( fn1 )).toContain( 'function fn1' );
        expect( objectStringify(() => 'test' )).toContain( 'function anonymous' );
        
        function namedFn() { return 1 }
        expect( objectStringify( namedFn )).toContain( 'function namedFn' );
    });

    test( 'should support custom bitLength configuration (64, 96, 128, 192, 256)', () =>
    {
        const obj = { message : 'hello world', nested : { val : 42 } };

        const hash64 = objectHash( obj, { bitLength : 64 });
        const hash96 = objectHash( obj, { bitLength : 96 });
        const hash128 = objectHash( obj, { bitLength : 128 });
        const hash192 = objectHash( obj, { bitLength : 192 });
        const hash256 = objectHash( obj, { bitLength : 256 });

        // Verify string lengths
        expect( hash64.length ).toBe( 14 );
        expect( hash96.length ).toBe( 21 );
        expect( hash128.length ).toBe( 28 );
        expect( hash192.length ).toBe( 42 );
        expect( hash256.length ).toBe( 56 );

        // Verify prefix inheritance
        expect( hash96.startsWith( hash64 )).toBe( true );
        expect( hash128.startsWith( hash96 )).toBe( true );
        expect( hash192.startsWith( hash128 )).toBe( true );
        expect( hash256.startsWith( hash192 )).toBe( true );

        // Verify incremental hasher outputs match
        const hasher = new Cyrb64Hash( 256 );

        hasher.update( 'hello' );

        const digest256 = hasher.digest();

        const hasher96 = new Cyrb64Hash( 96 );

        hasher96.update( 'hello' );

        const digest96 = hasher96.digest();

        expect( digest256.subarray( 0, 12 )).toStrictEqual( digest96 );
        expect( digest96.length ).toBe( 12 );
    });

    test( 'should correctly format Uint8Array to base-36 string using bytesToBase36', () =>
    {
        const bytes = new Uint8Array([ 0, 0, 0, 42, 0, 0, 0, 100 ]);
        const str = bytesToBase36( bytes );

        expect( str ).toBe( '0000016000002s' );
    });

    test( 'should support MurmurHash3 incremental hashing and updateBytes', () =>
    {
        const hasher1 = new MurmurHash3();

        hasher1.update( 'hello' );
        hasher1.update( 'world' );
        hasher1.update( '1234567890' );

        const hasher2 = new MurmurHash3();

        hasher2.update( 'helloworld1234567890' );

        expect( hasher1.digest()).toStrictEqual( hasher2.digest());

        const hasher3 = new MurmurHash3();

        hasher3.updateBytes( new Uint8Array([ 104, 101, 108, 108, 111 ]));

        const hasher4 = new MurmurHash3();

        hasher4.update( 'hello' );

        expect( hasher3.digest()).toStrictEqual( hasher4.digest());
    });

    test( 'should support MurmurHash3 custom bitLength configuration and prefix inheritance', () =>
    {
        const obj = { message : 'hello world', nested : { val : 42 } };

        const hash64 = objectHash( obj, { algorithm : 'murmur3', bitLength : 64 });
        const hash96 = objectHash( obj, { algorithm : 'murmur3', bitLength : 96 });
        const hash128 = objectHash( obj, { algorithm : 'murmur3', bitLength : 128 });
        const hash192 = objectHash( obj, { algorithm : 'murmur3', bitLength : 192 });
        const hash256 = objectHash( obj, { algorithm : 'murmur3', bitLength : 256 });

        // Verify string lengths
        expect( hash64.length ).toBe( 14 );
        expect( hash96.length ).toBe( 21 );
        expect( hash128.length ).toBe( 28 );
        expect( hash192.length ).toBe( 42 );
        expect( hash256.length ).toBe( 56 );

        // Verify prefix inheritance
        expect( hash96.startsWith( hash64 )).toBe( true );
        expect( hash128.startsWith( hash96 )).toBe( true );
        expect( hash192.startsWith( hash128 )).toBe( true );
        expect( hash256.startsWith( hash192 )).toBe( true );

        // Verify incremental hasher outputs match
        const hasher = new MurmurHash3( 256 );

        hasher.update( 'hello' );

        const digest256 = hasher.digest();

        const hasher96 = new MurmurHash3( 96 );

        hasher96.update( 'hello' );

        const digest96 = hasher96.digest();

        expect( digest256.subarray( 0, 12 )).toStrictEqual( digest96 );
        expect( digest96.length ).toBe( 12 );
    });

    test( 'should hash Sets and Maps deterministically with MurmurHash3 regardless of order', () =>
    {
        const set1 = new Set([ { id : 2 }, { id : 1 } ]);
        const set2 = new Set([ { id : 1 }, { id : 2 } ]);

        expect( objectHash( set1, { algorithm : 'murmur3' })).toBe( objectHash( set2, { algorithm : 'murmur3' }));

        const map1 = new Map();
        map1.set({ id : 2 }, 'two' );
        map1.set({ id : 1 }, 'one' );

        const map2 = new Map();
        map2.set({ id : 1 }, 'one' );
        map2.set({ id : 2 }, 'two' );

        expect( objectHash( map1, { algorithm : 'murmur3' })).toBe( objectHash( map2, { algorithm : 'murmur3' }));
    });

    test( 'should support passing any custom hasher factory or instance (e.g. Node crypto)', () =>
    {
        const obj = { message : 'hello world', sub : { a : 1, b : 2 }, binary : new Uint8Array([ 1, 2, 3 ]) };

        // Test passing a factory function
        const hashFactory = objectHash( obj, { hasher : () => crypto.createHash( 'sha256' ) });

        expect( typeof hashFactory ).toBe( 'string' );
        expect( hashFactory.length ).toBeGreaterThan( 20 );

        // Test passing a pre-created instance
        const hashInstance = objectHash( obj, { hasher : crypto.createHash( 'sha256' ) });

        expect( hashInstance ).toBe( hashFactory );

        // Test passing a pre-created instance without copy method
        const dummyInstance = {
            buf : '',
            update( str: string | Uint8Array )
            {
                this.buf += str.toString();
            },
            digest()
            {
                return 'dummy_digest';
            }
        };

        const hashDummy = objectHash( obj, { hasher : dummyInstance });

        expect( hashDummy ).toBe( 'dummy_digest' );

        // Test passing primitive value to hasher throws TypeError
        expect(() => objectHash( obj, { hasher : 42 as any })).toThrow( TypeError );

        // Test determinism with Set/Map sorting under the custom hasher
        const set1 = new Set([ { id : 2 }, { id : 1 } ]);
        const set2 = new Set([ { id : 1 }, { id : 2 } ]);

        const hSet1 = objectHash( set1, { hasher : () => crypto.createHash( 'sha256' ) });
        const hSet2 = objectHash( set2, { hasher : () => crypto.createHash( 'sha256' ) });

        expect( hSet1 ).toBe( hSet2 );
    });

    test( 'should support passing sha256 to algorithm or hasher option directly and support aliases', () =>
    {
        const obj = { message : 'hello world', sub : { a : 1, b : 2 } };

        // Test passing algorithm: 'sha256'
        const hashAlg = objectHash( obj, { algorithm : 'sha256' });

        expect( typeof hashAlg ).toBe( 'string' );
        expect( hashAlg.length ).toBeGreaterThan( 20 );

        // Test passing hasher: 'sha256'
        const hashHasher = objectHash( obj, { hasher : 'sha256' });

        expect( hashHasher ).toBe( hashAlg );

        // Test aliases mapping
        const hashFast = objectHash( obj, { algorithm : 'fast' });
        const hashCyrb = objectHash( obj, { algorithm : 'cyrb64' });
        const hashDefault = objectHash( obj ); // defaults to fast -> cyrb64

        expect( hashFast ).toBe( hashCyrb );
        expect( hashDefault ).toBe( hashCyrb );

        const hashBalanced = objectHash( obj, { algorithm : 'balanced' });
        const hashMurmur = objectHash( obj, { algorithm : 'murmur3' });

        expect( hashBalanced ).toBe( hashMurmur );

        const hashStrong = objectHash( obj, { algorithm : 'strong' });

        expect( hashStrong ).toBe( hashAlg );

        // Test determinism with Set/Map sorting under the custom algorithm
        const set1 = new Set([ { id : 2 }, { id : 1 } ]);
        const set2 = new Set([ { id : 1 }, { id : 2 } ]);

        const hSet1 = objectHash( set1, { algorithm : 'sha256' });
        const hSet2 = objectHash( set2, { algorithm : 'sha256' });

        expect( hSet1 ).toBe( hSet2 );
    });

    test( 'should support isomorphic sha256 fallback, algorithm-native bitLength defaults, uniform truncation, and custom hasher normalization (U2)', () =>
    {
        // Arrange
        const payload = { a : 1, b : [ 'hello', 'world' ] };

        // Act & Assert: Default bitLength per algorithm (8 bytes cyrb64/fast, 16 bytes murmur3/balanced, 32 bytes sha256/strong)
        const defaultHexEncoding: Encoding = 'hex';
        const validBitLengths: BitLength[] = [ 64, 96, 128, 192, 256 ];

        expect( defaultHexEncoding ).toBe( 'hex' );
        expect( objectHashBytes( payload, { algorithm : 'cyrb64' }).length ).toBe( 8 );
        expect( objectHashBytes( payload, { algorithm : 'fast' }).length ).toBe( 8 );
        expect( objectHashBytes( payload, { algorithm : 'murmur3' }).length ).toBe( 16 );
        expect( objectHashBytes( payload, { algorithm : 'balanced' }).length ).toBe( 16 );
        expect( objectHashBytes( payload, { algorithm : 'sha256' }).length ).toBe( 32 );
        expect( objectHashBytes( payload, { algorithm : 'strong' }).length ).toBe( 32 );
        expect( objectHashBytes( payload, { hasher : Sha256Hash }).byteLength ).toBe( 32 );
        expect( objectHashBytes( payload, { hasher : MurmurHash3 }).byteLength ).toBe( 16 );

        // Explicit bitLength overrides across sha256
        for( const bits of validBitLengths )
        {
            expect( objectHashBytes( payload, { algorithm : 'sha256', bitLength : bits }).length ).toBe( bits / 8 );
        }

        // Browser fallback equivalence when process.getBuiltinModule returns undefined
        const nodeShaHex = objectHash( payload, { algorithm : 'sha256', encoding : 'hex' });
        const nodeSha128 = objectHashBytes( payload, { algorithm : 'sha256', bitLength : 128 });
        const origGetBuiltin = ( globalThis as any ).process?.getBuiltinModule;

        try
        {
            if(( globalThis as any ).process )
            {
                ( globalThis as any ).process.getBuiltinModule = () => undefined;
            }

            const fallbackShaHex = objectHash( payload, { algorithm : 'sha256', encoding : 'hex' });
            const fallbackStrongHex = objectHash( payload, { algorithm : 'strong', encoding : 'hex' });
            const fallbackSha128 = objectHashBytes( payload, { algorithm : 'sha256', bitLength : 128 });

            expect( fallbackShaHex ).toBe( nodeShaHex );
            expect( fallbackStrongHex ).toBe( nodeShaHex );
            expect( fallbackSha128 ).toStrictEqual( nodeSha128 );
        }
        finally
        {
            if(( globalThis as any ).process )
            {
                ( globalThis as any ).process.getBuiltinModule = origGetBuiltin;
            }
        }

        // Invalid bitLength and encoding validation in objectHash / objectHashBytes / StreamingHash
        expect(() => objectHash( payload, { bitLength : 48 as any })).toThrow( /Invalid bitLength/i );
        expect(() => objectHash( payload, { encoding : 'utf8' as any })).toThrow( /Invalid encoding/i );
        expect(() => objectHashBytes( payload, { bitLength : 100 as any })).toThrow( /Invalid bitLength/i );
        expect(() => new StreamingHash({ bitLength : 16 as any })).toThrow( /Invalid bitLength/i );
        expect(() => new StreamingHash({ encoding : 'invalid' as any })).toThrow( /Invalid encoding/i );

        // Custom hasher returning string in objectHashBytes -> Uint8Array
        const strHasher = {
            update() {},
            digest()
            {
                return 'custom_str_digest';
            }
        };
        const rawFromStr = objectHashBytes( payload, { hasher : strHasher });
        expect( rawFromStr ).toBeInstanceOf( Uint8Array );
        expect( rawFromStr.constructor ).toBe( Uint8Array );
        expect( objectHashBytes( payload, { hasher : strHasher, bitLength : 64 }).byteLength ).toBe( 8 );

        // CustomHasher objects returning ArrayBuffer, DataView, and number[]
        const expected8 = new Uint8Array([ 1, 2, 3, 4, 5, 6, 7, 8 ]);
        const arrayBufferHasher = {
            update() {},
            digest()
            {
                return new Uint8Array([ 1, 2, 3, 4, 5, 6, 7, 8 ]).buffer;
            }
        };
        const dataViewHasher = {
            update() {},
            digest()
            {
                return new DataView( new Uint8Array([ 1, 2, 3, 4, 5, 6, 7, 8 ]).buffer );
            }
        };
        const numberArrayHasher = {
            update() {},
            digest()
            {
                return [ 1, 2, 3, 4, 5, 6, 7, 8 ];
            }
        };

        expect( objectHashBytes( payload, { hasher : arrayBufferHasher as any })).toStrictEqual( expected8 );
        expect( objectHashBytes( payload, { hasher : dataViewHasher as any })).toStrictEqual( expected8 );
        expect( objectHashBytes( payload, { hasher : numberArrayHasher as any })).toStrictEqual( expected8 );

        // Custom hasher class with leading comment before class keyword
        const CommentedHasher = ( 0, eval )( '(/* leading comment */ class CommentedHasher { update() {} digest() { return new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]); } })' );
        expect(() => objectHash( payload, { hasher : CommentedHasher })).not.toThrow();
        expect( objectHashBytes( payload, { hasher : CommentedHasher })).toStrictEqual( new Uint8Array([ 1, 2, 3, 4, 5, 6, 7, 8 ]));

        // Also test string hasher aliases ('cyrb64', 'murmur3', 'sha256', 'fast', 'balanced', 'strong') and factory returning undefined fallback
        expect( objectHash( payload, { hasher : 'cyrb64' })).toBe( objectHash( payload, { algorithm : 'cyrb64' }));
        expect( objectHash( payload, { hasher : 'murmur3' })).toBe( objectHash( payload, { algorithm : 'murmur3' }));
        expect( objectHash( payload, { hasher : 'md5' as any }).length ).toBeGreaterThan( 0 );

        // ES5 function constructor (returns undefined when called without new, falls back to new)
        function LegacyHasher( this: any )
        {
            if( !( this instanceof LegacyHasher )){ return undefined }
            ( this as any ).update = () => {};
            ( this as any ).digest = () => new Uint8Array([ 9, 8, 7, 6, 5, 4, 3, 2 ]);
        }
        expect( objectHashBytes( payload, { hasher : LegacyHasher as any })).toStrictEqual( new Uint8Array([ 9, 8, 7, 6, 5, 4, 3, 2 ]));

        // Unsupported string hasher when Node crypto is unavailable
        const origGetBuiltin2 = ( globalThis as any ).process?.getBuiltinModule;
        try
        {
            if(( globalThis as any ).process )
            {
                ( globalThis as any ).process.getBuiltinModule = () => undefined;
            }
            expect(() => objectHash( payload, { hasher : 'md5' as any })).toThrow( /Unsupported hashing algorithm: md5/i );
        }
        finally
        {
            if(( globalThis as any ).process )
            {
                ( globalThis as any ).process.getBuiltinModule = origGetBuiltin2;
            }
        }

        // Native Node ESM child-process smoke test on built dist/hash.js (AE6)
        const esmOutput = execFileSync(
            process.execPath,
            [
                '--input-type=module',
                '-e',
                'import objectHash, { objectHashBytes, Sha256Hash } from "./dist/hash.js"; const h = objectHash({ a: 1 }, { algorithm: "sha256" }); const b = objectHashBytes({ a: 1 }, { algorithm: "sha256", bitLength: 128 }); const s = new Sha256Hash(128); s.update("abc"); console.log(JSON.stringify({ hLen: h.length, bLen: b.byteLength, isUint8: b instanceof Uint8Array, sLen: s.digest().byteLength }));'
            ],
            { encoding : 'utf8' }
        );
        const parsedEsm = JSON.parse( esmOutput.trim());
        expect( parsedEsm.hLen ).toBeGreaterThan( 20 );
        expect( parsedEsm.bLen ).toBe( 16 );
        expect( parsedEsm.isUint8 ).toBe( true );
        expect( parsedEsm.sLen ).toBe( 16 );
    });

    test( 'StreamingHash should frame chunks to prevent boundary collisions and allow repeated non-destructive digests across all algorithms (U2 / AE3)', () =>
    {
        for( const algorithm of [ 'cyrb64', 'murmur3', 'sha256' ] as const )
        {
            const s1 = new StreamingHash({ algorithm });
            const s2 = new StreamingHash({ algorithm });

            const h1 = s1.update( 12 ).update( 3 ).digest();
            const h2 = s2.update( 1 ).update( 23 ).digest();

            expect( h1 ).not.toBe( h2 );

            // Repeated digest() and digestBytes() must be non-destructive
            const h1Repeat = s1.digest();
            const b1 = s1.digestBytes();
            expect( h1Repeat ).toBe( h1 );
            expect( b1 ).toBeInstanceOf( Uint8Array );

            // reset() must clear state cleanly
            s1.reset();
            expect( s1.update( 1 ).update( 23 ).digest()).toBe( h2 );
        }
    });

    test( 'should prevent delimiter-injection collisions across binary views, Symbols, RegExps, Errors, Sets, and Maps (U3 / AE1 / R1)', () =>
    {
        for( const algorithm of [ 'cyrb64', 'murmur3', 'sha256' ] as const )
        {
            // AE1: Binary array delimiter injection
            const binA = [ new Uint8Array( Buffer.from( 'a),Uint8Array(b' )) ];
            const binB = [ new Uint8Array( Buffer.from( 'a' )), new Uint8Array( Buffer.from( 'b' )) ];

            expect( objectStringify( binA )).not.toBe( objectStringify( binB ));
            expect( objectHash( binA, { algorithm })).not.toBe( objectHash( binB, { algorithm }));

            // Symbol delimiter injection
            const symA = [ Symbol( 'a),Symbol(b' ) ];
            const symB = [ Symbol( 'a' ), Symbol( 'b' ) ];

            expect( objectStringify( symA )).not.toBe( objectStringify( symB ));
            expect( objectHash( symA, { algorithm })).not.toBe( objectHash( symB, { algorithm }));

            // Set delimiter injection
            const setA = new Set([ '3:"a",3:"b"' ]);
            const setB = new Set([ 'a', 'b' ]);

            expect( objectStringify( setA )).not.toBe( objectStringify( setB ));
            expect( objectHash( setA, { algorithm })).not.toBe( objectHash( setB, { algorithm }));

            // Map delimiter injection
            const mapA = new Map([[ 'a', 'b",12:3:"c"=>3:"d' ]]);
            const mapB = new Map([[ 'a', 'b' ], [ 'c', 'd' ]]);

            expect( objectStringify( mapA )).not.toBe( objectStringify( mapB ));
            expect( objectHash( mapA, { algorithm })).not.toBe( objectHash( mapB, { algorithm }));

            // Error delimiter injection
            const errA = [ new Error( 'a),Error(5:Error,1:b' ) ];
            const errB = [ new Error( 'a' ), new Error( 'b' ) ];

            expect( objectStringify( errA )).not.toBe( objectStringify( errB ));
            expect( objectHash( errA, { algorithm })).not.toBe( objectHash( errB, { algorithm }));

            // RegExp delimiter injection
            const regA = [ /a\/,\/b/ ];
            const regB = [ /a/, /b/ ];

            expect( objectStringify( regA )).not.toBe( objectStringify( regB ));
            expect( objectHash( regA, { algorithm })).not.toBe( objectHash( regB, { algorithm }));
        }
    });

    test( 'should serialize binary views identically across sortArrays, Set, Map, and StreamingHash (U3 / AE2 / R2)', () =>
    {
        const singleBinArr = [ new Uint8Array([ 1, 2, 3 ]) ];

        for( const algorithm of [ 'cyrb64', 'murmur3', 'sha256' ] as const )
        {
            const unsortedHash = objectHash( singleBinArr, { algorithm, sortArrays : false });
            const sortedHash = objectHash( singleBinArr, { algorithm, sortArrays : true });

            expect( sortedHash ).toBe( unsortedHash );
        }

        // Offset TypedArray and DataView slice isolation
        const backing = new Uint8Array([ 9, 1, 2, 3, 9 ]).buffer;
        const sliceView = new Uint8Array( backing, 1, 3 );
        const directView = new Uint8Array([ 1, 2, 3 ]);
        const dataView1 = new DataView( backing, 1, 3 );
        const dataView2 = new DataView( new Uint8Array([ 1, 2, 3 ]).buffer );

        expect( objectStringify( sliceView )).toBe( 'Uint8Array(3:010203)' );
        expect( objectHash( sliceView )).toBe( objectHash( directView ));
        expect( objectStringify( dataView1 )).toBe( 'DataView(3:010203)' );
        expect( objectHash( dataView1 )).toBe( objectHash( dataView2 ));

        // SharedArrayBuffer content hashing
        if( typeof SharedArrayBuffer !== 'undefined' )
        {
            const sab1 = new SharedArrayBuffer( 3 );
            const sab2 = new SharedArrayBuffer( 3 );
            const sab3 = new SharedArrayBuffer( 3 );
            new Uint8Array( sab1 ).set([ 4, 5, 6 ]);
            new Uint8Array( sab2 ).set([ 4, 5, 6 ]);
            new Uint8Array( sab3 ).set([ 4, 5, 7 ]);

            expect( objectStringify( sab1 )).toBe( 'SharedArrayBuffer(3:040506)' );
            expect( objectHash( sab1 )).toBe( objectHash( sab2 ));
            expect( objectHash( sab1 )).not.toBe( objectHash( sab3 ));
        }
    });

    test( 'should handle Invalid Date, boxed special numbers, boxed BigInt, Error cause, and AggregateError.errors (U3 / R4)', () =>
    {
        // Invalid Date
        const invalidDate1 = new Date( NaN );
        const invalidDate2 = new Date( 'not-a-date' );
        expect(() => objectHash( invalidDate1 )).not.toThrow();
        expect( objectStringify( invalidDate1 )).toBe( 'Date(Invalid Date)' );
        expect( objectHash( invalidDate1 )).toBe( objectHash( invalidDate2 ));
        expect( objectHash( invalidDate1 )).not.toBe( objectHash( new Date( 0 )));

        // Boxed NaN, Infinity, -Infinity, -0
        expect( objectStringify( new Number( NaN ))).toBe( 'NaN' );
        expect( objectStringify( new Number( Infinity ))).toBe( 'Infinity' );
        expect( objectStringify( new Number( -Infinity ))).toBe( '-Infinity' );
        expect( objectStringify( new Number( -0 ))).toBe( objectStringify( -0 ));
        expect( objectHash( new Number( NaN ))).not.toBe( objectHash( new Number( Infinity )));
        expect( objectHash( new Number( Infinity ))).not.toBe( objectHash( new Number( -Infinity )));
        expect( objectHash( new Number( NaN ))).not.toBe( objectHash( null ));
        expect( objectHash( new Number( NaN ))).not.toBe( objectHash( new Number( 0 )));

        // Boxed BigInt
        const boxedBig1 = Object( 42n );
        const boxedBig2 = Object( 42n );
        const boxedBig3 = Object( 99n );
        expect( objectStringify( boxedBig1 )).toBe( '42n' );
        expect( objectHash( boxedBig1 )).toBe( objectHash( boxedBig2 ));
        expect( objectHash( boxedBig1 )).toBe( objectHash( 42n ));
        expect( objectHash( boxedBig1 )).not.toBe( objectHash( boxedBig3 ));

        // Error with cause and AggregateError with errors
        const errWithCause1 = new Error( 'outer', { cause : new Error( 'root1' ) });
        const errWithCause2 = new Error( 'outer', { cause : new Error( 'root2' ) });
        expect( objectHash( errWithCause1 )).not.toBe( objectHash( errWithCause2 ));
        expect( objectStringify( new Error( 'msg', { cause : 'c' }))).toBe( 'Error(5:Error,3:msg,cause="c")' );

        const agg1 = new AggregateError([ new Error( 'e1' ) ], 'agg' );
        const agg2 = new AggregateError([ new Error( 'e2' ) ], 'agg' );
        expect( objectHash( agg1 )).not.toBe( objectHash( agg2 ));
    });

    test( 'should evaluate options.stringify before built-in handlers and toJSON, and handle self-returning toJSON (U3 / AE4 / R5 / R6)', () =>
    {
        // AE4: options.stringify intercepts object with toJSON before toJSON runs
        let toJSONCalled = false;
        const item = {
            id : 'abc',
            toJSON()
            {
                toJSONCalled = true;

                return { id : 'from-toJSON' };
            }
        };

        const serialized = objectStringify( item, {
            stringify : ( v: any ) => ( v && v.id === 'abc' ? 'custom-abc' : undefined )
        });

        expect( serialized ).toBe( 'custom-abc' );
        expect( toJSONCalled ).toBe( false );

        // Fallback when options.stringify returns undefined
        const fallbackSerialized = objectStringify( item, {
            stringify : () => undefined
        });
        expect( fallbackSerialized ).toBe( '{"id":"from-toJSON"}' );
        expect( toJSONCalled ).toBe( true );

        // Self-returning toJSON (returns this) falls through to property serialization instead of *Circular*
        const selfToJson: any = { x : 10, y : 20 };
        Object.defineProperty( selfToJson, 'toJSON', {
            value()
            {
                return this;
            },
            enumerable : false
        });

        expect( objectStringify( selfToJson )).toBe( '{"x":10,"y":20}' );

        // options.stringify intercepts RegExp, Set, Map, and Uint8Array before built-in handlers
        const customBuiltins = ( v: any ) =>
        {
            if( v instanceof RegExp ){ return 'custom-regexp' }

            if( v instanceof Set ){ return 'custom-set' }

            if( v instanceof Map ){ return 'custom-map' }

            if( v instanceof Uint8Array ){ return 'custom-uint8' }

            return undefined;
        };

        expect( objectStringify( /abc/g, { stringify : customBuiltins })).toBe( 'custom-regexp' );
        expect( objectStringify( new Set([ 1, 2 ]), { stringify : customBuiltins })).toBe( 'custom-set' );
        expect( objectStringify( new Map([[ 'k', 'v' ]]), { stringify : customBuiltins })).toBe( 'custom-map' );
        expect( objectStringify( new Uint8Array([ 1, 2, 3 ]), { stringify : customBuiltins })).toBe( 'custom-uint8' );
    });

    test( 'should sort mixed string and duplicate-description Symbol keys transitively and in linear depth time (U3 / AE5 / R11 / R12)', () =>
    {
        // Transitive ordering when mixing string key 'Symbol(dup)' with duplicate Symbol('dup') keys
        const s1 = Symbol( 'dup' );
        const s2 = Symbol( 'dup' );

        const mixed1: any = {};
        mixed1['Symbol(dup)'] = 1;
        mixed1[s1] = 'z';
        mixed1[s2] = 'a';

        const mixed2: any = {};
        mixed2[s1] = 'z';
        mixed2['Symbol(dup)'] = 1;
        mixed2[s2] = 'a';

        const mixed3: any = {};
        mixed3[s2] = 'a';
        mixed3[s1] = 'z';
        mixed3['Symbol(dup)'] = 1;

        expect( objectStringify( mixed1 )).toBe( objectStringify( mixed2 ));
        expect( objectStringify( mixed2 )).toBe( objectStringify( mixed3 ));
        expect( objectHash( mixed1 )).toBe( objectHash( mixed2 ));
        expect( objectHash( mixed2 )).toBe( objectHash( mixed3 ));

        // AE5: Depth-25 nested trees with duplicate Symbol('dup') keys added in opposite insertion orders
        let tree1: any = { leaf : 'end' };
        let tree2: any = { leaf : 'end' };

        for( let level = 0; level < 25; ++level )
        {
            const sym1 = Symbol( 'dup' );
            const sym2 = Symbol( 'dup' );
            const prev1 = tree1;
            const prev2 = tree2;
            tree1 = { [sym1] : prev1, [sym2] : level };
            tree2 = { [sym2] : level, [sym1] : prev2 };
        }

        expect( objectHash( tree1 )).toBe( objectHash( tree2 ));

        // Duplicate-description symbols with one or both undefined values under ignoreUndefinedProperties: true and false
        const uSym1 = Symbol( 'dup' );
        const uSym2 = Symbol( 'dup' );
        const oneUndef1 = { [uSym1] : undefined, [uSym2] : 1 };
        const oneUndef2 = { [uSym2] : 1, [uSym1] : undefined };
        const bothUndef = { [Symbol( 'dup' )] : undefined, [Symbol( 'dup' )] : undefined };

        expect( objectHash( oneUndef1, { ignoreUndefinedProperties : true })).toBe( objectHash( oneUndef2, { ignoreUndefinedProperties : true }));
        expect( objectStringify( oneUndef1, { ignoreUndefinedProperties : true })).toBe( '{Symbol(3:dup):1}' );
        expect( objectHash( oneUndef1, { ignoreUndefinedProperties : false })).toBe( objectHash( oneUndef2, { ignoreUndefinedProperties : false }));
        expect( objectStringify( oneUndef1, { ignoreUndefinedProperties : false })).toBe( '{Symbol(3:dup):1,Symbol(3:dup):undefined}' );
        expect( objectStringify( bothUndef, { ignoreUndefinedProperties : true })).toBe( '{}' );
        expect( objectStringify( bothUndef, { ignoreUndefinedProperties : false })).toBe( '{Symbol(3:dup):undefined,Symbol(3:dup):undefined}' );

        // Duplicate-description symbols with excludeValues: true
        const exclDup1 = { [Symbol( 'dup' )] : 1, [Symbol( 'dup' )] : 2 };
        const exclDup2 = { [Symbol( 'dup' )] : 2, [Symbol( 'dup' )] : 1 };

        expect( objectHash( exclDup1, { excludeValues : true })).toBe( objectHash( exclDup2, { excludeValues : true }));
        expect( objectStringify( exclDup1, { excludeValues : true })).toBe( '{Symbol(3:dup):,Symbol(3:dup):}' );

        // Non-enumerable symbol key is ignored
        const objWithHiddenSym: any = { [Symbol( 'dup' )] : 1 };
        Object.defineProperty( objWithHiddenSym, Symbol( 'hidden' ), { value : 1, enumerable : false });

        expect( objectStringify( objWithHiddenSym )).toBe( '{Symbol(3:dup):1}' );
        expect( objectHash( objWithHiddenSym )).toBe( objectHash({ [Symbol( 'dup' )] : 1 }));

        // Duplicate-description symbols with identical values and includeKeys/excludeKeys with symbols
        const eqSym1 = Symbol( 'eq' );
        const eqSym2 = Symbol( 'eq' );
        const eqObj = { [eqSym1] : 'sameVal', [eqSym2] : 'sameVal', a : 1 };
        expect( objectStringify( eqObj )).toContain( 'Symbol(2:eq):"sameVal",Symbol(2:eq):"sameVal"' );
        expect( objectStringify( eqObj, { includeKeys : [ eqSym1 ] })).toBe( '{Symbol(2:eq):"sameVal"}' );
        expect( objectStringify( eqObj, { excludeKeys : [ eqSym1, eqSym2 ] })).toBe( '{"a":1}' );
    });

    test( 'fuzz_hash.cjs should execute across diverse fuzzed byte buffers without throwing (U4 / R15)', () =>
    {
        const fuzzOutput = execFileSync(
            process.execPath,
            [
                '-e',
                'const fuzzer = require("./fuzz_hash.cjs"); for (let s = 0; s < 50; ++s) { const b = Buffer.alloc(128); for (let i = 0; i < 128; ++i) b[i] = (s * 31 + i * 17) & 0xff; fuzzer.fuzz(b); } console.log("ok");'
            ],
            { encoding : 'utf8' }
        );
        expect( fuzzOutput.trim()).toBe( 'ok' );
    });

    test( 'should throw an error for unsupported algorithm', () =>
    {
        expect(() => objectHash({}, { algorithm : 'invalid' as any })).toThrow( 'Unsupported hashing algorithm: invalid' );
    });


    describe( 'Isomorphic converters tests', () =>
    {
        test( 'should encode byte arrays correctly using Buffer when available', () =>
        {
            const testCases = [
                new Uint8Array([]),
                new Uint8Array([ 0 ]),
                new Uint8Array([ 255 ]),
                new Uint8Array([ 1, 2 ]),
                new Uint8Array([ 1, 2, 3 ]),
                new Uint8Array([ 1, 2, 3, 4 ]),
                new Uint8Array([ 1, 2, 3, 4, 5 ]),
                new Uint8Array([ 10, 20, 30, 40, 50, 60, 70, 80 ]),
                new Uint8Array( Array.from({ length : 32 }, ( _, i ) => i ))
            ];

            for( let i = 0; i < testCases.length; ++i )
            {
                const bytes = testCases[i];

                // Hex
                const hexBuf = Buffer.from( bytes ).toString( 'hex' );
                expect( bytesToHex( bytes )).toBe( hexBuf );

                // Base64
                const b64Buf = Buffer.from( bytes ).toString( 'base64' );
                expect( bytesToBase64( bytes )).toBe( b64Buf );

                // Base64Url
                const b64UrlBuf = Buffer.from( bytes ).toString( 'base64url' );
                expect( bytesToBase64Url( bytes )).toBe( b64UrlBuf );

                // Base36 & Base62 results should be deterministic strings
                expect( typeof bytesToBase36( bytes )).toBe( 'string' );
                expect( typeof bytesToBase62( bytes )).toBe( 'string' );
            }
        });

        test( 'should encode byte arrays identically when Buffer is not available (browser fallback)', () =>
        {
            const testCases = [
                new Uint8Array([]),
                new Uint8Array([ 0 ]),
                new Uint8Array([ 255 ]),
                new Uint8Array([ 1, 2 ]),
                new Uint8Array([ 1, 2, 3 ]),
                new Uint8Array([ 1, 2, 3, 4 ]),
                new Uint8Array([ 1, 2, 3, 4, 5 ]),
                new Uint8Array([ 10, 20, 30, 40, 50, 60, 70, 80 ]),
                new Uint8Array( Array.from({ length : 32 }, ( _, i ) => i ))
            ];

            const originalBuffer = ( global as any ).Buffer;
            try
            {
                delete ( global as any ).Buffer;

                for( let i = 0; i < testCases.length; ++i )
                {
                    const bytes = testCases[i];

                    // Hex
                    const expectedHex = originalBuffer.from( bytes ).toString( 'hex' );
                    expect( bytesToHex( bytes )).toBe( expectedHex );

                    // Base64
                    const expectedB64 = originalBuffer.from( bytes ).toString( 'base64' );
                    expect( bytesToBase64( bytes )).toBe( expectedB64 );

                    // Base64Url
                    const expectedB64Url = originalBuffer.from( bytes ).toString( 'base64url' );
                    expect( bytesToBase64Url( bytes )).toBe( expectedB64Url );

                    // Base36 & Base62
                    expect( typeof bytesToBase36( bytes )).toBe( 'string' );
                    expect( typeof bytesToBase62( bytes )).toBe( 'string' );
                }
            }
            finally
            {
                ( global as any ).Buffer = originalBuffer;
            }
        });

        test( 'should respect the encoding option in objectHash and objectStringify', () =>
        {
            const obj = { val : 'hello world', number : 12345, list : [ 1, 2, 3 ] };

            const encodings = [ 'hex', 'base36', 'base62', 'base64', 'base64url' ] as const;

            for( let i = 0; i < encodings.length; ++i )
            {
                const encoding = encodings[i];
                const hashVal = objectHash( obj, { encoding });
                expect( typeof hashVal ).toBe( 'string' );
                expect( hashVal.length ).toBeGreaterThan( 0 );

                // Verify encoding output formats
                if( encoding === 'base64url' )
                {
                    expect( hashVal ).not.toContain( '+' );
                    expect( hashVal ).not.toContain( '/' );
                    expect( hashVal ).not.toContain( '=' );
                }
                else if( encoding === 'hex' )
                {
                    expect( /^[0-9a-f]+$/.test( hashVal )).toBe( true );
                }

                // Verify encodeBytes directly
                const bytes = new Uint8Array([ 1, 2, 3, 4 ]);
                const encoded = encodeBytes( bytes, encoding );
                expect( typeof encoded ).toBe( 'string' );
            }

            // Verify encodeBytes defaults to base36
            const bytes = new Uint8Array([ 1, 2, 3, 4 ]);
            expect( encodeBytes( bytes )).toBe( bytesToBase36( bytes ));
        });
    });

    describe( 'Hasher class tests', () =>
    {
        test( 'should initialize Hasher class with options and call stringify and hash', () =>
        {
            const obj = { b : 2, a : 1 };
            const hasher = new Hasher({ sortArrays : true, encoding : 'hex' });

            // stringify method
            expect( hasher.stringify( obj )).toBe( '{"a":1,"b":2}' );

            // hash method
            const expectedHash = objectHash( obj, { sortArrays : true, encoding : 'hex' });
            expect( hasher.hash( obj )).toBe( expectedHash );

            // large payload exceeding 8192-char internal buffer flush threshold
            const largeObj = { data : 'a'.repeat( 9000 ), more : 'b'.repeat( 100 ) };
            expect( hasher.hash( largeObj )).toBe( objectHash( largeObj, { sortArrays : true, encoding : 'hex' }));
            expect( objectHash( largeObj, { algorithm : 'murmur3' }).length ).toBe( 28 );
            expect( objectHash( 'café', { algorithm : 'murmur3' }).length ).toBe( 28 );
            expect( objectHash({ toJSON : () => objectHash({ inner : 1 }) }).length ).toBe( 14 );
        });
    });

    describe( 'Additional Coverage Tests', () =>
    {
        test( 'should fall back to default serialization if stringify returns undefined', () =>
        {
            const obj = { a : 1, b : 2 };
            const hashVal = objectHash( obj, { stringify : () => undefined });
            const normalHash = objectHash( obj );
            expect( hashVal ).toBe( normalHash );
        });

        test( 'should deterministically hash objects with Symbol keys', () =>
        {
            const sym1 = Symbol( 'desc1' );
            const sym2 = Symbol( 'desc2' );
            const symNoDesc = Symbol();

            const obj1 = {
                [sym2]      : 'value2',
                [sym1]      : 'value1',
                [symNoDesc] : 'nodesc',
                normalKey   : 'normal'
            };

            const obj2 = {
                [symNoDesc] : 'nodesc',
                normalKey   : 'normal',
                [sym2]      : 'value2',
                [sym1]      : 'value1'
            };

            expect( objectHash( obj1 )).toBe( objectHash( obj2 ));

            const stringified = objectStringify( obj1 );
            expect( stringified ).toContain( 'Symbol(5:desc1)' );
            expect( stringified ).toContain( 'Symbol(5:desc2)' );
            expect( stringified ).toContain( 'Symbol(0:)' );
        });

        test( 'should support native crypto algorithms and throw on unsupported algorithms', () =>
        {
            const obj = { test : 'data' };

            const hashSha = objectHash( obj, { algorithm : 'sha256' });
            const hashStrong = objectHash( obj, { algorithm : 'strong' });
            expect( hashSha ).toBe( hashStrong );

            expect(() => objectHash( obj, { algorithm : 'unknown' as any })).toThrowError( 'Unsupported hashing algorithm: unknown' );
        });

        test( 'MurmurHash3 should handle empty string/bytes updates and default to 128-bit (16 bytes)', () =>
        {
            const hasher = new MurmurHash3();
            hasher.update( '' );
            hasher.updateBytes( new Uint8Array());
            const digest = hasher.digest();
            expect( digest ).toBeInstanceOf( Uint8Array );
            expect( digest.length ).toBe( 16 );
        });

        test( 'should validate bitLength and encoding in base and algorithm constructors (U1)', () =>
        {
            // Arrange
            const invalidBitLengths = [ 0, 32, 72, 512, NaN, -64 ] as any[];
            const invalidEncodings = [ 'utf8', 'ascii', '', 'binary' ] as any[];

            // Act & Assert
            for( const invalid of invalidBitLengths )
            {
                expect(() => validateBitLength( invalid )).toThrow( /Invalid bitLength/i );
                expect(() => new Cyrb64Hash( invalid )).toThrow( /Invalid bitLength/i );
                expect(() => new MurmurHash3( invalid )).toThrow( /Invalid bitLength/i );
                expect(() => new Sha256Hash( invalid )).toThrow( /Invalid bitLength/i );
            }

            for( const invalidEnc of invalidEncodings )
            {
                expect(() => encodeBytes( new Uint8Array([ 1, 2, 3 ]), invalidEnc )).toThrow( /Invalid encoding/i );
            }
        });

        test( 'Cyrb64Hash and MurmurHash3 multi-pass seeds should not cancel under XOR-1 first-character differences (U1)', () =>
        {
            // Arrange
            const hasherA = new Cyrb64Hash( 128 );
            const hasherAt = new Cyrb64Hash( 128 );

            // Act
            hasherA.update( 'A_rest_of_payload' );
            hasherAt.update( '@_rest_of_payload' );

            const digestA = hasherA.digest();
            const digestAt = hasherAt.digest();

            // Assert
            expect( digestA.subarray( 0, 8 )).not.toStrictEqual( digestAt.subarray( 8, 16 ));
            expect( digestA.subarray( 8, 16 )).not.toStrictEqual( digestAt.subarray( 0, 8 ));

            const m1 = new MurmurHash3( 256 );
            const m2 = new MurmurHash3( 256 );
            m1.update( 'A_rest_of_payload_1234567890' );
            m2.update( '@_rest_of_payload_1234567890' );

            const md1 = m1.digest();
            const md2 = m2.digest();

            expect( md1.subarray( 0, 16 )).not.toStrictEqual( md2.subarray( 16, 32 ));
            expect( md1.subarray( 16, 32 )).not.toStrictEqual( md2.subarray( 0, 16 ));
        });

        test( 'Sha256Hash should match FIPS 180-4 test vectors, UTF-8, incremental updates, non-destructive digest, and bitLength truncation (U1)', () =>
        {
            // Arrange & Act & Assert: Empty string ""
            const hEmpty = new Sha256Hash();
            hEmpty.update( '' );
            hEmpty.updateBytes( new Uint8Array( 0 ));
            expect( bytesToHex( hEmpty.digest())).toBe( 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' );

            // "abc"
            const hAbc = new Sha256Hash();
            hAbc.update( 'abc' );
            expect( bytesToHex( hAbc.digest())).toBe( 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' );
            // Non-destructive repeated digest()
            expect( bytesToHex( hAbc.digest())).toBe( 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' );

            // 56-byte boundary (448 bits -> padding wraps into second 64-byte block)
            const h448 = new Sha256Hash();
            h448.update( 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq' );
            expect( bytesToHex( h448.digest())).toBe( '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1' );

            // Multi-block (> 64 bytes, 112 bytes)
            const h896 = new Sha256Hash();
            h896.update( 'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu' );
            expect( bytesToHex( h896.digest())).toBe( 'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1' );

            // Incremental update and updateBytes with UTF-8 multi-byte characters (emoji + CJK)
            const utf8Text = 'Hello 🌍 世界! '.repeat( 10 );
            const hSingle = new Sha256Hash();
            hSingle.update( utf8Text );

            const hChunked = new Sha256Hash();
            const encoded = new TextEncoder().encode( utf8Text );
            hChunked.updateBytes( encoded.subarray( 0, 7 ));
            hChunked.updateBytes( encoded.subarray( 7, 64 ));
            hChunked.updateBytes( encoded.subarray( 64, 130 ));
            hChunked.updateBytes( encoded.subarray( 130 ));

            expect( hChunked.digest()).toStrictEqual( hSingle.digest());

            // Truncation for bitLengths 64, 96, 128, 192, 256
            const bitLengths = [ 64, 96, 128, 192, 256 ] as const;
            const fullDigest = hAbc.digest();

            for( const bits of bitLengths )
            {
                const hTrunc = new Sha256Hash( bits );
                hTrunc.update( 'abc' );
                const d = hTrunc.digest();
                expect( d.length ).toBe( bits / 8 );
                expect( d ).toStrictEqual( fullDigest.subarray( 0, bits / 8 ));

                const cTrunc = new Cyrb64Hash( bits );
                cTrunc.update( 'abc' );
                cTrunc.updateBytes( new Uint8Array([ 1, 2, 3 ]));
                expect( cTrunc.digest().length ).toBe( bits / 8 );

                const mTrunc = new MurmurHash3( bits );
                mTrunc.update( 'abc' );
                expect( mTrunc.digest().length ).toBe( bits / 8 );
            }
        });

        test( 'MurmurHash3 should process all tail sizes (1 to 15 bytes) correctly', () =>
        {
            for( let len = 1; len <= 15; ++len )
            {
                const bytes = new Uint8Array( len );

                for( let i = 0; i < len; ++i ) { bytes[i] = i + 1 }

                const hasher = new MurmurHash3( 128 );
                hasher.updateBytes( bytes );
                const digest = hasher.digest();

                expect( digest.length ).toBe( 16 );
            }
        });

        test( 'should respect custom toJSON methods on plain objects and custom class instances', () =>
        {
            const objWithToJSON = {
                a      : 1,
                toJSON : () => ({ custom : 'serialized' })
            };

            class CustomClassWithToJSON
            {
                toJSON()
                {
                    return 'customString';
                }
            }

            expect( objectStringify( objWithToJSON )).toBe( '{"custom":"serialized"}' );
            expect( objectStringify( new CustomClassWithToJSON())).toBe( '"customString"' );
        });

        test( 'should support boxed Symbols by value rather than reference', () =>
        {
            const boxedSym1 = Object( Symbol( 'description' ));
            const boxedSym2 = Object( Symbol( 'description' ));

            expect( objectStringify( boxedSym1 )).toBe( 'Symbol(11:description)' );
            expect( objectHash( boxedSym1 )).toBe( objectHash( boxedSym2 ));
        });

        test( 'should serialize and hash URLSearchParams by value', () =>
        {
            const params1 = new URLSearchParams( 'a=1&b=2' );
            const params2 = new URLSearchParams( 'a=1&b=2' );
            const params3 = new URLSearchParams( 'a=2&b=3' );

            expect( objectStringify( params1 )).toBe( 'URLSearchParams(a=1&b=2)' );
            expect( objectHash( params1 )).toBe( objectHash( params2 ));
            expect( objectHash( params1 )).not.toBe( objectHash( params3 ));
        });

        test( 'should sort Symbol keys deterministically even with identical descriptions', () =>
        {
            const sym1 = Symbol( 'same' );
            const sym2 = Symbol( 'same' );

            const obj1 = {
                [sym2] : 'value2',
                [sym1] : 'value1'
            };

            const obj2 = {
                [sym1] : 'value1',
                [sym2] : 'value2'
            };

            expect( objectHash( obj1 )).toBe( objectHash( obj2 ));
        });

        test( 'should sort Symbol keys deterministically regardless of other symbols hashed prior in the process', () =>
        {
            const otherSym = Symbol( 'same' );
            objectHash({ [otherSym] : 'other' });

            const sym1 = Symbol( 'same' );
            const sym2 = Symbol( 'same' );

            const obj1 = {
                [sym2] : 'value2',
                [sym1] : 'value1'
            };

            const obj2 = {
                [sym1] : 'value1',
                [sym2] : 'value2'
            };

            expect( objectHash( obj1 )).toBe( objectHash( obj2 ));
        });

        test( 'should hash references deterministically in the same process regardless of other objects hashed prior', () =>
        {
            const fn = () => {};
            const hash1 = objectHash({ f : fn });

            objectHash({ f : () => {} });
            objectHash({ f : () => {} });

            const hash2 = objectHash({ f : fn });
            expect( hash1 ).toBe( hash2 );
        });

        test( 'randomID should fall back to Node crypto and Math.random if Web Crypto is unavailable', () =>
        {
            const originalCrypto = ( globalThis as any ).crypto;

            try
            {
                delete ( globalThis as any ).crypto;

                const fn1 = () => {};
                const hash1 = objectHash({ f : fn1 });
                expect( typeof hash1 ).toBe( 'string' );

                const nodeCrypto = ( globalThis as any ).process.getBuiltinModule( 'crypto' );
                const originalRandomBytes = nodeCrypto.randomBytes;
                try
                {
                    nodeCrypto.randomBytes = undefined;

                    const fn2 = () => {};
                    const hash2 = objectHash({ f : fn2 });
                    expect( typeof hash2 ).toBe( 'string' );
                }
                finally
                {
                    nodeCrypto.randomBytes = originalRandomBytes;
                }
            }
            finally
            {
                ( globalThis as any ).crypto = originalCrypto;
            }
        });

        describe( 'excludeKeys option', () =>
        {
            test( 'should exclude specified keys at top level', () =>
            {
                const obj = { a : 1, b : 2, _id : 'abc', updatedAt : 12345 };
                const hash1 = objectHash( obj, { excludeKeys : ['_id', 'updatedAt'] });
                const hash2 = objectHash({ a : 1, b : 2 });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should exclude keys recursively in nested objects', () =>
            {
                const obj = { a : 1, nested : { b : 2, _id : 'inner' } };
                const hash1 = objectHash( obj, { excludeKeys : ['_id'] });
                const hash2 = objectHash({ a : 1, nested : { b : 2 } });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should not affect Symbol keys', () =>
            {
                const sym = Symbol( 'keep' );
                const obj = { _id : 'skip', [sym] : 'value' };
                const hash1 = objectHash( obj, { excludeKeys : ['_id'] });

                expect( typeof hash1 ).toBe( 'string' );
                expect( hash1.length ).toBeGreaterThan( 0 );
                expect( hash1 ).toBe( objectHash({ [sym] : 'value' }));
            });
        });

        describe( 'includeKeys option', () =>
        {
            test( 'should include only specified keys at top level', () =>
            {
                const obj = { a : 1, b : 2, c : 3, d : 4 };
                const hash1 = objectHash( obj, { includeKeys : ['a', 'b'] });
                const hash2 = objectHash({ a : 1, b : 2 });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should include keys recursively in nested objects', () =>
            {
                const obj = { a : 1, nested : { b : 2, c : 3 } };
                const hash1 = objectHash( obj, { includeKeys : ['a', 'nested', 'b'] });
                const hash2 = objectHash({ a : 1, nested : { b : 2 } });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should take precedence over excludeKeys when both are specified', () =>
            {
                const obj = { a : 1, b : 2, c : 3 };
                const hash1 = objectHash( obj, { includeKeys : ['a', 'b'], excludeKeys : ['a'] });
                const hash2 = objectHash({ a : 1, b : 2 });

                expect( hash1 ).toBe( hash2 );
            });
        });

        describe( 'excludeValues option', () =>
        {
            test( 'should hash only the object shape when excludeValues is true', () =>
            {
                const obj1 = { a : 1, b : 'hello', c : true };
                const obj2 = { a : 999, b : 'world', c : false };
                const hash1 = objectHash( obj1, { excludeValues : true });
                const hash2 = objectHash( obj2, { excludeValues : true });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should produce different hashes for different shapes', () =>
            {
                const obj1 = { a : 1, b : 2 };
                const obj2 = { a : 1, c : 2 };
                const hash1 = objectHash( obj1, { excludeValues : true });
                const hash2 = objectHash( obj2, { excludeValues : true });

                expect( hash1 ).not.toBe( hash2 );
            });

            test( 'should apply recursively to nested objects', () =>
            {
                const obj1 = { a : { b : 1 } };
                const obj2 = { a : { b : 999 } };
                const hash1 = objectHash( obj1, { excludeValues : true });
                const hash2 = objectHash( obj2, { excludeValues : true });

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should work with objectStringify', () =>
            {
                const str1 = objectStringify({ a : 1, b : 2 }, { excludeValues : true });
                const str2 = objectStringify({ a : 100, b : 200 }, { excludeValues : true });

                expect( str1 ).toBe( str2 );
            });
        });

        describe( 'Promise handling', () =>
        {
            test( 'should serialize Promise as Promise(pending)', () =>
            {
                const p = new Promise(() => {});
                const str = objectStringify( p );

                expect( str ).toBe( 'Promise(pending)' );
            });

            test( 'should produce identical hashes for different Promises', () =>
            {
                const p1 = new Promise(() => {});
                const p2 = Promise.resolve( 42 );

                expect( objectHash( p1 )).toBe( objectHash( p2 ));
            });
        });

        describe( 'WeakRef / WeakMap / WeakSet handling', () =>
        {
            test( 'should hash WeakRef by dereferencing its target', () =>
            {
                const target = { x : 42 };
                const ref = new WeakRef( target );
                const str = objectStringify( ref );

                expect( str ).toBe( 'WeakRef(' + objectStringify( target ) + ')' );
            });

            test( 'should serialize WeakMap as opaque', () =>
            {
                const wm = new WeakMap();
                wm.set({}, 'value' );
                const str = objectStringify( wm );

                expect( str ).toBe( 'WeakMap(opaque)' );
            });

            test( 'should serialize WeakSet as opaque', () =>
            {
                const ws = new WeakSet();
                ws.add({});
                const str = objectStringify( ws );

                expect( str ).toBe( 'WeakSet(opaque)' );
            });

            test( 'should produce identical hashes for different WeakMaps', () =>
            {
                const wm1 = new WeakMap();
                const wm2 = new WeakMap();
                wm1.set({}, 'a' );
                wm2.set({}, 'b' );

                expect( objectHash( wm1 )).toBe( objectHash( wm2 ));
            });

            test( 'should produce identical hashes for different WeakSets', () =>
            {
                const ws1 = new WeakSet();
                const ws2 = new WeakSet();
                ws1.add({});
                ws2.add({});

                expect( objectHash( ws1 )).toBe( objectHash( ws2 ));
            });
        });

        describe( 'objectHashBytes', () =>
        {
            test( 'should return a Uint8Array', () =>
            {
                const result = objectHashBytes({ a : 1, b : 2 });

                expect( result ).toBeInstanceOf( Uint8Array );
                expect( result.length ).toBeGreaterThan( 0 );
            });

            test( 'should return same bytes for same input', () =>
            {
                const bytes1 = objectHashBytes({ x : 'hello' });
                const bytes2 = objectHashBytes({ x : 'hello' });

                expect( bytes1 ).toEqual( bytes2 );
            });

            test( 'should return different bytes for different input', () =>
            {
                const bytes1 = objectHashBytes({ a : 1 });
                const bytes2 = objectHashBytes({ b : 2 });

                expect( bytes1 ).not.toEqual( bytes2 );
            });

            test( 'should respect algorithm and bitLength options', () =>
            {
                const bytes64 = objectHashBytes( 'test', { algorithm : 'cyrb64', bitLength : 64 });
                const bytes128 = objectHashBytes( 'test', { algorithm : 'murmur3', bitLength : 128 });

                expect( bytes64.length ).toBe( 8 );
                expect( bytes128.length ).toBe( 16 );
            });
        });

        describe( 'StreamingHash API', () =>
        {
            test( 'should support chained update().digest()', () =>
            {
                const stream = new StreamingHash();
                const result = stream.update( 'hello' ).update( 42 ).digest();

                expect( typeof result ).toBe( 'string' );
                expect( result.length ).toBeGreaterThan( 0 );
            });

            test( 'should support Hasher.prototype.createHash() to reuse configured options', () =>
            {
                const hasher = new Hasher({ algorithm : 'murmur3', encoding : 'hex', bitLength : 128 });
                const stream = hasher.createHash();
                const result = stream.update( 'hello' ).update( 42 ).digest();

                expect( typeof result ).toBe( 'string' );
                // A 128-bit MurmurHash3 hex digest has 32 characters
                expect( result.length ).toBe( 32 );
            });

            test( 'should support standalone new StreamingHash() construction', () =>
            {
                const stream = new StreamingHash({ algorithm : 'cyrb64' });
                const result = stream.update( 'hello' ).digest();

                expect( typeof result ).toBe( 'string' );
                expect( result.length ).toBeGreaterThan( 0 );
            });

            test( 'should support digestBytes()', () =>
            {
                const stream = new StreamingHash();
                const bytes = stream.update({ x : 1 }).digestBytes();

                expect( bytes ).toBeInstanceOf( Uint8Array );
                expect( bytes.length ).toBeGreaterThan( 0 );
            });

            test( 'should support reset() to clear state', () =>
            {
                const stream = new StreamingHash();
                const hash1 = stream.update( 'a' ).digest();

                stream.reset();
                stream.update( 'a' );
                const hash2 = stream.digest();

                expect( hash1 ).toBe( hash2 );
            });

            test( 'should produce different digests for different update sequences', () =>
            {
                const s1 = new StreamingHash();
                const s2 = new StreamingHash();

                const result1 = s1.update( 'a' ).update( 'b' ).digest();
                const result2 = s2.update( 'b' ).update( 'a' ).digest();

                expect( result1 ).not.toBe( result2 );
            });

            test( 'should respect options passed to constructor', () =>
            {
                const s1 = new StreamingHash({ algorithm : 'murmur3' });
                const s2 = new StreamingHash({ algorithm : 'cyrb64' });

                const result1 = s1.update( 'test' ).digest();
                const result2 = s2.update( 'test' ).digest();

                expect( result1 ).not.toBe( result2 );
            });
        });

        describe( 'Golden Stability Snapshots', () =>
        {
            test( 'should match precalculated hashes for all algorithms', () =>
            {
                const sym = Symbol( 'test-symbol' );
                const symNoDesc = Symbol();
                const symSame1 = Symbol( 'same' );
                const symSame2 = Symbol( 'same' );

                const objWithToJSON = {
                a      : 1,
                toJSON : () => ({ custom : 'serialized' })
            };

                class CustomClassWithToJSON
                {
                    toJSON()
                    {
                        return 'customString';
                    }
                }

                const cases = [
                { name : 'undefined', val : undefined, expected : { cyrb64 : '1bp0z6i0ccfje0', murmur3 : '0kshffl0knhv3904eqnv41j02xud', sha256 : '1t7ipo81me4cxf0k628zw00i7fcl0mzfhrf1ga8jnl1dx7ad116wvocs' } },
                { name : 'null', val : null, expected : { cyrb64 : '1k622w40cyx0wp', murmur3 : '0agt99e1g6opc30z1gptz00uhd37', sha256 : '0w82hso1ct1tov1egi1v70tmenbe1knpmck1x6bvwb12uheaa1x8aiob' } },
                { name : 'true', val : true, expected : { cyrb64 : '0vy7m1w0dany9w', murmur3 : '0sw0mpr15aaslg0qur09d15vgwix', sha256 : '1efeal70u2m5j002rbx2c1p8bkkr1biex251455d2j1ig29pw0k38oiz' } },
                { name : 'false', val : false, expected : { cyrb64 : '1icmybb1cfcxmj', murmur3 : '1ovklyc1rhg7f812950930h1o7jy', sha256 : '1y4j2w5143wqkq17x3qwv0ayldh21ox3exv1e01jpv0w7kco40msimy2' } },
                { name : 'hello', val : 'hello', expected : { cyrb64 : '0ynwak70phyl85', murmur3 : '0ys3k3q0k6sy3c0ech7io07eufy4', sha256 : '0p5ikry0flus8i0y44w4j0ubmmxx1f9kntk155k8q80m4yqyn0hjdapm' } },
                { name : 'empty_string', val : '', expected : { cyrb64 : '1jrck0004d38of', murmur3 : '0nr284c1tms2nt10okogt1fpp4uk', sha256 : '056ldqj08j5rep1txp7ob054n1m60gdvdx10vvz7hr09vi2sg0h2f2na' } },
                { name : 'number_42', val : 42, expected : { cyrb64 : '1sx7w750aiugos', murmur3 : '0wgber4102xyyk0dhfwd20k9zxi0', sha256 : '0vzhjn802v9itp1ascwy61m09pxa05zzkei1imbdq30tpq2jp07jz7m1' } },
                { name : 'number_neg_pi', val : -3.14, expected : { cyrb64 : '00u5v0c18zcxgs', murmur3 : '1388cq116239z80wrlpq3062695h', sha256 : '0tnh1oh0yuf9q51eanbl51l2fi0x0fcstvb15xp5fs0qqqsho1dwasd5' } },
                { name : 'number_nan', val : NaN, expected : { cyrb64 : '08e34o01e6l6gc', murmur3 : '02gg5z10okvh0n1wtyh3w0n0cts0', sha256 : '1naokao0q0j8sw0dyrfvf0b330d71sr26fz0w597lc0bxqi3k1idjf32' } },
                { name : 'number_inf', val : Infinity, expected : { cyrb64 : '0008xvt1wnodtm', murmur3 : '0g69gtp0ivxp2q11bv2v20hjx14p', sha256 : '1lpwnn116u5ri90fcvkqj10n5bre0w03kst196xnd002xge3h1eohk40' } },
                { name : 'number_neg_inf', val : -Infinity, expected : { cyrb64 : '0004krl19rlchq', murmur3 : '0qq6let0eokjfh14by57k0rrsgwg', sha256 : '1j0szkh1ge5xeo1utdvq503d81is0o5loer1y13rmx1abr8ki1cjsugp' } },
                { name : 'bigint', val : 12345678901234567890n, expected : { cyrb64 : '1updgie0pssuzl', murmur3 : '1089vax0ay9fcb0ygenz315i7pfm', sha256 : '1bsatrz1y2ogoi0lhglnv0fxnza40er1y8m1a4ylda0ymv1y9095kmpg' } },
                { name : 'symbol_desc', val : sym, expected : { cyrb64 : '1wj8mdc0cn2epm', murmur3 : '1oc5n0q1bwqn0510rrs6b1kwpn01', sha256 : '0ihqc4g07dygrp1ua621q0tjak921ql6vld10jjxai0qj2ej81ol4vnc' } },
                { name : 'symbol_nodesc', val : symNoDesc, expected : { cyrb64 : '1984xh00z33j95', murmur3 : '0k4mm0p1037f1c1kdg20t0qjozq7', sha256 : '0m0fugp0jguj021coxofl049gzfz0zbpqfv1nybml31n5xskw07g0qvx' } },
                { name : 'plain_object', val : { a : 1, b : 2 }, expected : { cyrb64 : '0mfbhsk1k9xxs9', murmur3 : '0umekk61053jbe0ro7olf1e5e9nw', sha256 : '0impji70xd51c30ue5ybn0hmehnj1iycbp30fksgno12i7v0811s2l4n' } },
                { name : 'plain_object_alt_order', val : { b : 2, a : 1 }, expected : { cyrb64 : '0mfbhsk1k9xxs9', murmur3 : '0umekk61053jbe0ro7olf1e5e9nw', sha256 : '0impji70xd51c30ue5ybn0hmehnj1iycbp30fksgno12i7v0811s2l4n' } },
                { name : 'nested_object', val : { x : { y : { z : 3 } } }, expected : { cyrb64 : '02za47w0zzd13g', murmur3 : '09rhse515097r50qqur4d0nx7dhd', sha256 : '1n5qamz0gjjnwj1n73j2o1og2qk01r7kj6o1k4obq210m2u8a162lzuo' } },
                { name : 'array', val : [3, 2, 1], expected : { cyrb64 : '1hjdiu10kau8mf', murmur3 : '151nlqp1k24k391e19rep1t9jbj5', sha256 : '0dja0in175ejf21u4p6471vm665q0su23zr08394gr10dr37l0m4d759' } },
                { name : 'set', val : new Set([2, 1]), expected : { cyrb64 : '06cepib1pd2adu', murmur3 : '05h6yv91ytpb7s1g6l2hg01je3z8', sha256 : '0zzeok5036algt07ssy691ysvukf06meuc81cwkerm0odh3we1bwdvau' } },
                { name : 'map', val : new Map([['b', 2], ['a', 1]]), expected : { cyrb64 : '0n9wbrk0p7ey1k', murmur3 : '0860d7v12nlujy0wgbzay17wwkmd', sha256 : '12bjm5j0w9yzz10024zzb16u494v1qfho3g0cj988o0rw1cx718uue9m' } },
                { name : 'boxed_string', val : new String( 'boxed' ), expected : { cyrb64 : '1sitr570hwmpi4', murmur3 : '1v8b7jr1qsz9f4194jhdj0xcbkph', sha256 : '0m10n690scutva1tn9nxk15xlrva015732r0b2vwnz1vt73zl0fddftn' } },
                { name : 'boxed_number', val : new Number( 123 ), expected : { cyrb64 : '19weemc1hspbnf', murmur3 : '0u71aip0xjk9zo08828350jph2l3', sha256 : '1a63dcp08y7z4t0i66zqf1ujwf5k18h35fj1yscvwe16lu2uv1wpjxsz' } },
                { name : 'boxed_boolean', val : new Boolean( true ), expected : { cyrb64 : '0vy7m1w0dany9w', murmur3 : '0sw0mpr15aaslg0qur09d15vgwix', sha256 : '1efeal70u2m5j002rbx2c1p8bkkr1biex251455d2j1ig29pw0k38oiz' } },
                { name : 'boxed_symbol', val : Object( Symbol( 'boxed-symbol' )), expected : { cyrb64 : '023mmtq17fcw61', murmur3 : '1wbqc620gsd91s07gvlbq15fe5e1', sha256 : '1nip8lt0l06ljp1h432cs0yawejc0wq3pp01uk0zu61lyzsmp0rasqhr' } },
                { name : 'date', val : new Date( '2026-07-20T07:20:00.000Z' ), expected : { cyrb64 : '0e3j8gr1v4nvni', murmur3 : '0ffx0h5143jwkv1211gp413yt27s', sha256 : '0o8zn8m1b6hb5a19m4xlb074nvlz0hqp0980kik5en182obkh018yr22' } },
                { name : 'regexp', val : /abc/gi, expected : { cyrb64 : '1t2t0yk1p4eyld', murmur3 : '01nlqqr02d98im16zt7y40oxcrud', sha256 : '1lppco00pu1pck1dxv33r09v528v0kjr6m70gj21e21g4q7u41bnkxwi' } },
                { name : 'error', val : new Error( 'error message' ), expected : { cyrb64 : '0n277jc1ww3946', murmur3 : '0d288qk0k521zw1v2g1o510b9m7a', sha256 : '1rvesbz1xr3f5z03lkiui09pht861pr8w1n1a51ig31knrvg510k7rtq' } },
                { name : 'url', val : new URL( 'https://example.com/foo' ), expected : { cyrb64 : '0ucgoaj1sd3uxf', murmur3 : '0fo5ly71nhbaj60gdqi131idaimp', sha256 : '07qio3h03f3du81ekp3qw1t2go5e10n83960wqq43j1mi160r1d8bbcw' } },
                { name : 'url_search_params', val : new URLSearchParams( 'x=1&y=2' ), expected : { cyrb64 : '00ps6tb0525c3a', murmur3 : '0uarccw02r55og0fqek141nwx7ym', sha256 : '11iqdif0v3r7li0nl3jby1tfypg90st11su1czoos20ackwgo1tvgms3' } },
                { name : 'to_json_object', val : objWithToJSON, expected : { cyrb64 : '12tqpro0r475iu', murmur3 : '0wmse800j0gyi20xw58ea1l3g4gw', sha256 : '04a4b9v1a9cf8h0ylmb840me0eit102w1mf00jtqz90z7dby60byaqlt' } },
                { name : 'to_json_class', val : new CustomClassWithToJSON(), expected : { cyrb64 : '1unra0p1b5ffmb', murmur3 : '0t0bu2n0mk3lqf08305pa04ds5uo', sha256 : '14kw3n01nj8uzi087mi9y1y1lx631wmfs9513hgra715dqq650nwzw26' } },
                { name : 'uint8array', val : new Uint8Array([1, 2, 3]), expected : { cyrb64 : '0chs6mv08vlfn2', murmur3 : '0rb7vw10uyzgzi0qrm9kt0cdyoik', sha256 : '0ttzmly0orz0ct0utn1qk1xiv4gf0neladp0yqkcqf0kduzt60gn4tb6' } },
                { name : 'duplicate_symbols', val : { [symSame2] : 'v2', [symSame1] : 'v1' }, expected : { cyrb64 : '19b12fb1jvcxgo', murmur3 : '0w6z5v81nymbxl1icxhbg1nde65l', sha256 : '0b7e5241g13bh016g1kd00nuwghe1oep5lo0pv6p851ojeeug0s3rwxp' } },
                { name : 'nested_array_of_objects', val : [ { a : 1, b : [ 2, 3 ] }, { c : { d : 4 } } ], expected : { cyrb64 : '1keegjg11a9l5a', murmur3 : '0016j2n1yyrdcp092dz9y1u48gvm', sha256 : '0ncebj90cwa2t20ndzptk0iihs9r0ww7jfl1gdhuyi1j9z7w2194vaa1' } },
                { name : 'deep_mixed_structure', val : { a : [ { x : 1 } ], b : new Map([ [ 'key', { nested : [ 1, 2 ] } ] ]) }, expected : { cyrb64 : '10joepe0qq1feg', murmur3 : '1577j2t0awp89k0rxs7x61r0umbi', sha256 : '1pzwh330lxo62n1pp49u00fjtkyf18rqvqf0lr42wp0ihcrjm0emhhfn' } },
                { name : 'complex_nested_json', val : { user : { id : 123, profile : { name : 'John', tags : ['admin', 'user'] } }, meta : { status : 'active' } }, expected : { cyrb64 : '1n7wmzj1v0q51v', murmur3 : '08ziee20gk8izo06xvlbs0fa04uk', sha256 : '0j9iq3x1r9y48z0yyzclf1bgqbvq1cwwel60y4fu5o0u5nf9z1rigban' } },
                { name : 'array_of_mixed_types', val : [ 1, 'text', { obj : true }, [ 1, 2 ], new Set([3, 4]) ], expected : { cyrb64 : '00f0f32005h4iz', murmur3 : '0rnj6he13i5k200ol47ad105yujj', sha256 : '13821m500hxcjs12si5gk02dc5q21hy20gk0psxtjv1td4ztm06ey5nx' } }
            ];

                for( const c of cases )
                {
                    expect( objectHash( c.val, { algorithm : 'cyrb64' })).toBe( c.expected.cyrb64 );
                    expect( objectHash( c.val, { algorithm : 'murmur3' })).toBe( c.expected.murmur3 );
                    expect( objectHash( c.val, { algorithm : 'sha256' })).toBe( c.expected.sha256 );
                }
            });
        });

        describe( 'v1.3.0 Hardening and Fixes', () =>
        {
            test( 'should support reset() on Cyrb64Hash, MurmurHash3, and Sha256Hash', () =>
            {
                for( const Alg of [ Cyrb64Hash, MurmurHash3, Sha256Hash ])
                {
                    const h = new Alg();
                    h.update( 'payload' );
                    const first = h.digest();

                    h.update( 'extra' );
                    h.reset();
                    h.update( 'payload' );
                    const second = h.digest();

                    expect( second ).toStrictEqual( first );
                }
            });

            test( 'should reset built-in hasher instances in Hasher and StreamingHash and expose Hasher.hashBytes()', () =>
            {
                const hInst = new Cyrb64Hash( 64 );
                const hasher = new Hasher({ hasher : hInst, encoding : 'hex' });

                const h1 = hasher.hash({ a : 1 });
                const h2 = hasher.hash({ a : 1 });
                const b1 = hasher.hashBytes({ a : 1 });
                const b2 = hasher.hashBytes({ a : 1 });

                expect( h1 ).toBe( h2 );
                expect( b1 ).toBeInstanceOf( Uint8Array );
                expect( b1 ).toStrictEqual( b2 );
                expect( b1 ).toStrictEqual( objectHashBytes({ a : 1 }, { algorithm : 'cyrb64' }));

                const sInst = new MurmurHash3( 128 );
                const stream = new StreamingHash({ hasher : sInst, encoding : 'hex' });

                stream.update( 'hello' );
                const s1 = stream.digest();
                stream.reset();
                stream.update( 'hello' );
                const s2 = stream.digest();

                expect( s1 ).toBe( s2 );

                // Non-resettable custom hasher instance throws on Hasher construction and StreamingHash.reset()
                const nonResettable = { update : () => {}, digest : () => 'ok' };

                expect(() => new Hasher({ hasher : nonResettable })).toThrow( TypeError );

                const nonResettableStream = new StreamingHash({ hasher : nonResettable });
                nonResettableStream.update( 'x' );
                expect( nonResettableStream.digest()).toBe( 'ok' );
                expect(() => nonResettableStream.reset()).toThrow( TypeError );
            });

            test( 'should clone options and validate eagerly in Hasher and StreamingHash constructors', () =>
            {
                const opts: any = { algorithm : 'cyrb64', encoding : 'hex' };
                const hasher = new Hasher( opts );
                const expected = hasher.hash({ a : 1 });

                opts.algorithm = 'sha256';
                opts.encoding = 'base64';

                expect( hasher.hash({ a : 1 })).toBe( expected );
                expect(() => new Hasher({ algorithm : 'unknown' as any })).toThrow( 'Unsupported hashing algorithm: unknown' );
                expect(() => new Hasher({ encoding : 'invalid' as any })).toThrow( 'Invalid encoding' );
                expect(() => new Hasher({ bitLength : 32 as any })).toThrow( 'Invalid bitLength' );
            });

            test( 'should reject invalid hasher options and preserve factory errors without double invocation', () =>
            {
                expect(() => objectHash({ a : 1 }, { hasher : null as any })).toThrow( TypeError );
                expect(() => objectHash({ a : 1 }, { hasher : 123 as any })).toThrow( TypeError );
                expect(() => objectHash({ a : 1 }, { hasher : {} as any })).toThrow( TypeError );

                const arrowFactory = () => { throw new Error( 'real arrow error' ) };
                expect(() => objectHash({ a : 1 }, { hasher : arrowFactory })).toThrow( 'real arrow error' );

                let calls = 0;

                function plainFactory()
                {
                    calls++;
                    throw new Error( 'real plain error' );
                }

                expect(() => objectHash({ a : 1 }, { hasher : plainFactory as any })).toThrow( 'real plain error' );
                expect( calls ).toBe( 1 );

                class ClassHasher
                {
                    #buf = '';
                    update( s: string ) { this.#buf += s }
                    digest() { return this.#buf }
                }

                expect( objectHash( 'hi', { hasher : ClassHasher })).toBe( '"hi"' );
                expect( objectHash( 'hi', { hasher : () => new ClassHasher(), bitLength : 64 })).toBe( '"hi"' );
            });

            test( 'should hash cross-realm vm plain objects and built-ins deterministically', () =>
            {
                const vmObj1 = vm.runInNewContext( '({ a: 1, b: 2 })' );
                const vmObj2 = vm.runInNewContext( '({ b: 2, a: 1 })' );

                expect( objectStringify( vmObj1 )).toBe( '{"a":1,"b":2}' );
                expect( objectHash( vmObj1 )).toBe( objectHash( vmObj2 ));
                expect( objectHash( vmObj1 )).toBe( objectHash({ a : 1, b : 2 }));

                const vmDate = vm.runInNewContext( 'new Date("2026-07-20T07:20:00.000Z")' );
                const vmRegex = vm.runInNewContext( '/abc/gi' );
                const vmErr = vm.runInNewContext( 'new Error("cross")' );
                const vmSet = vm.runInNewContext( 'new Set([2, 1])' );
                const vmMap = vm.runInNewContext( 'new Map([["b", 2], ["a", 1]])' );
                const vmBuf = vm.runInNewContext( 'new ArrayBuffer(2)' );
                const vmStr = vm.runInNewContext( 'new String("x")' );

                expect( objectStringify( vmDate )).toBe( '2026-07-20T07:20:00.000Z' );
                expect( objectStringify( vmRegex )).toBe( 'RegExp(3:abc,gi)' );
                expect( objectStringify( vmErr )).toBe( 'Error(5:Error,5:cross)' );
                expect( objectStringify( vmSet )).toBe( objectStringify( new Set([1, 2])));
                expect( objectStringify( vmMap )).toBe( objectStringify( new Map([['a', 1], ['b', 2]])));
                expect( objectStringify( vmBuf )).toBe( objectStringify( new ArrayBuffer( 2 )));
                expect( objectStringify( vmStr )).toBe( '"x"' );
            });

            test( 'should serialize sparse arrays consistently with sortArrays: true and false', () =>
            {
                const sparse1 = new Array( 2 );
                // eslint-disable-next-line no-sparse-arrays
                const sparse2 = [, 'a'];

                expect( objectStringify( sparse1, { sortArrays : false })).toBe( '[undefined,undefined]' );
                expect( objectStringify( sparse1, { sortArrays : true })).toBe( '[undefined,undefined]' );
                expect( objectStringify( sparse2, { sortArrays : false })).toBe( '[undefined,"a"]' );
                expect( objectStringify( sparse2, { sortArrays : true })).toBe( '["a",undefined]' );
            });

            test( 'should recurse into nested objects and arrays when excludeValues is true', () =>
            {
                expect( objectStringify({ a : { b : 1 } }, { excludeValues : true })).toBe( '{"a":{"b":}}' );
                expect( objectStringify({ a : { x : 1, y : 2 } }, { excludeValues : true })).toBe( '{"a":{"x":,"y":}}' );
                expect( objectStringify({ a : 123 }, { excludeValues : true })).toBe( '{"a":}' );
                expect( objectHash({ a : { b : 1 } }, { excludeValues : true })).not.toBe( objectHash({ a : 123 }, { excludeValues : true }));

                // Arrays with excludeValues
                expect( objectStringify({ a : [ 1, { x : 2 } ] }, { excludeValues : true })).toBe( '{"a":[,{"x":}]}' );
                expect( objectStringify({ a : [ 1, { x : 2 } ] }, { excludeValues : true, sortArrays : true })).toBe( '{"a":[,{"x":}]}' );

                // Duplicate-description symbols under excludeValues: true sort by nested shape
                const s1 = Symbol( 'dup' );
                const s2 = Symbol( 'dup' );
                const symShape1 = { [s1] : { z : 1 }, [s2] : { a : 1 } };
                const symShape2 = { [s1] : { a : 9 }, [s2] : { z : 9 } };

                expect( objectStringify( symShape1, { excludeValues : true })).toBe( '{Symbol(3:dup):{"a":},Symbol(3:dup):{"z":}}' );
                expect( objectHash( symShape1, { excludeValues : true })).toBe( objectHash( symShape2, { excludeValues : true }));
            });

            test( 'should coerce non-string Error name/message, copy pooled Buffers, and read symbol getters once', () =>
            {
                const weirdErr: any = new Error( 'ok' );
                weirdErr.name = 123;
                weirdErr.message = 456;

                expect( objectStringify( weirdErr )).toBe( 'Error(3:123,3:456)' );

                // Digest bytes must not retain a pooled Node Buffer 8KB slab
                const digestBytes = objectHashBytes({ a : 1 }, { algorithm : 'sha256', bitLength : 64 });
                expect( digestBytes.byteLength ).toBe( 8 );
                expect( digestBytes.buffer.byteLength ).toBe( 8 );

                // Symbol property getter is invoked only once even with duplicate descriptions
                let reads = 0;
                const symA = Symbol( 'same' );
                const symB = Symbol( 'same' );
                const getterObj: any = { [symB] : 'b' };
                Object.defineProperty( getterObj, symA,
                    {
                        enumerable : true,
                        get()
                        {
                            reads++;

                            return 'a';
                        }
                    });

                expect( objectStringify( getterObj )).toBe( '{Symbol(4:same):"a",Symbol(4:same):"b"}' );
                expect( reads ).toBe( 1 );
            });
        });
    });
});
