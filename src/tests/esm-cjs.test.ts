import { describe, it, expect } from 'vitest';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const currentDir = path.dirname( fileURLToPath( import.meta.url ));
const distEsmPath = path.resolve( currentDir, '../../dist/hash.js' );
const distCjsPath = path.resolve( currentDir, '../../dist/hash.cjs' );
const requireCjs = createRequire( import.meta.url );

describe( 'Built ESM & CJS Dual Package Exports', () =>
{
    it( 'imports dist/hash.js cleanly in Node.js ESM with default and named exports', async () =>
    {
        // Arrange
        const esmUrl = pathToFileURL( distEsmPath ).href;

        // Act
        const mod = await import( esmUrl );
        const sample = { b : 2, a : 1 };
        const hasher = new mod.Hasher({ encoding : 'hex' });
        const stream = hasher.createHash();

        stream.update( sample );

        // Assert
        expect( mod.objectHash ).toBe( mod.default );
        expect( mod.default( sample )).toBe( mod.objectHash( sample ));
        expect( mod.objectStringify( sample )).toBe( '{"a":1,"b":2}' );
        expect( mod.objectHashBytes( sample )).toBeInstanceOf( Uint8Array );
        expect( hasher.hashBytes( sample )).toBeInstanceOf( Uint8Array );
        expect( typeof stream.digest()).toBe( 'string' );
        expect( typeof mod.Cyrb64Hash ).toBe( 'function' );
        expect( typeof mod.MurmurHash3 ).toBe( 'function' );
        expect( typeof mod.Sha256Hash ).toBe( 'function' );
    });

    it( 'requires dist/hash.cjs cleanly in Node.js CJS with direct, default, and named exports', () =>
    {
        // Arrange & Act
        const mod = requireCjs( distCjsPath );
        const sample = { b : 2, a : 1 };
        const hasher = new mod.Hasher({ encoding : 'hex' });
        const stream = hasher.createHash();

        stream.update( sample );

        // Assert
        expect( typeof mod ).toBe( 'function' );
        expect( mod.default ).toBe( mod );
        expect( mod.objectHash ).toBe( mod );
        expect( mod( sample )).toBe( mod.default( sample ));
        expect( mod.objectStringify( sample )).toBe( '{"a":1,"b":2}' );
        expect( mod.objectHashBytes( sample )).toBeInstanceOf( Uint8Array );
        expect( hasher.hashBytes( sample )).toBeInstanceOf( Uint8Array );
        expect( typeof stream.digest()).toBe( 'string' );
        expect( typeof mod.Cyrb64Hash ).toBe( 'function' );
        expect( typeof mod.MurmurHash3 ).toBe( 'function' );
        expect( typeof mod.Sha256Hash ).toBe( 'function' );
    });
});
