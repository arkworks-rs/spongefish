#![cfg(feature = "derive")]

use core::marker::PhantomData;

use spongefish::{Codec, Encoding, FromUniform, NargReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Codec)]
struct TaggedValue<T, const N: usize> {
    value: u32,
    #[spongefish(skip)]
    _marker: PhantomData<(T, [(); N])>,
}

/// Skipped generic fields still need `Default` in the generated decoding
/// implementations, even when their type has no codec implementation.
#[derive(Debug, PartialEq, Eq, Codec)]
struct Cached<T> {
    value: u32,
    #[spongefish(skip)]
    cache: T,
}

#[test]
fn codec_derive_handles_generic_types() {
    let tagged = TaggedValue::<u8, 4> {
        value: 7,
        _marker: PhantomData,
    };

    let encoded = tagged.encode();
    assert_eq!(encoded.as_ref(), 7u32.to_le_bytes());

    let serialized = tagged.encode();
    let reader = NargReader::new(serialized.as_ref());
    let roundtrip = reader.read::<TaggedValue<u8, 4>>().expect("roundtrip");
    assert_eq!(roundtrip.value, tagged.value);
    assert!(reader.is_empty());

    #[allow(clippy::items_after_statements)]
    fn assert_codec<T: Codec>(_: &T) {}
    assert_codec(&tagged);
}

#[test]
fn codec_derive_bounds_skipped_generic_fields_by_default() {
    let cached = Cached {
        value: 0x1234_5678,
        cache: String::from("not encoded"),
    };

    let encoded = cached.encode();
    let reader = NargReader::new(encoded.as_ref());
    let decoded = reader.read::<Cached<String>>().expect("roundtrip");
    assert_eq!(decoded.value, cached.value);
    assert_eq!(decoded.cache, String::new());
    assert!(reader.is_empty());

    let sampled =
        Cached::<String>::from_uniform(repr::<Cached<String>>(&cached.value.to_le_bytes()));
    assert_eq!(sampled.value, cached.value);
    assert_eq!(sampled.cache, String::new());
}

#[test]
fn codec_derive_ignores_shadowed_prelude_names() {
    struct AsRef;
    struct Default;
    struct Ok;

    #[derive(Debug, PartialEq, Eq, Codec)]
    struct Record(u8, #[spongefish(skip)] u8);

    let _ = (AsRef, Default, Ok);
    let record = Record(42, 1);
    let encoded = record.encode();
    assert_eq!(encoded.as_ref(), &[42]);

    let reader = NargReader::new(encoded.as_ref());
    assert_eq!(reader.read::<Record>().expect("roundtrip"), Record(42, 0));
    assert_eq!(Record::from_uniform(repr::<Record>(&[42])), Record(42, 0));
}

#[test]
fn derives_use_trait_methods_even_when_inherent_methods_exist() {
    #[derive(Default, Encoding)]
    struct Field([u8; 1]);

    impl Field {
        const fn default(byte: u8) -> Self {
            Self([byte])
        }

        fn encode(&self, dst: &mut [u8]) {
            dst.copy_from_slice(&self.0);
        }
    }

    impl AsMut<[u8]> for Field {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl FromUniform for Field {
        type Repr = Self;

        fn from_uniform(buf: Self::Repr) -> Self {
            buf
        }
    }

    #[derive(Encoding, FromUniform)]
    struct Record(Field);

    let record = Record(Field::default(42));
    let mut expected = [0];
    record.0.encode(&mut expected);
    assert_eq!(record.encode().as_ref(), &expected);
    let Record(Field(bytes)) = Record::from_uniform(repr::<Record>(&expected));
    assert_eq!(bytes, expected);
}

/// Mixed field widths, so an off-by-one in the derived offsets shows up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Codec)]
struct Header {
    tag: u8,
    id: u32,
    #[spongefish(skip)]
    cached: u32,
    nonce: u64,
}

/// The tuple-struct branch of the derive, with a skipped trailing field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Codec)]
struct Pair(u16, u8, #[spongefish(skip)] u32);

/// A `Repr` whose `AsMut<[u8]>` slice is narrower than its `size_of` — the
/// padding case that used to make the derive silently slice the wrong bytes.
#[derive(Default)]
struct PaddedRepr {
    data: [u8; 2],
    _padding: u64,
}

impl AsMut<[u8]> for PaddedRepr {
    fn as_mut(&mut self) -> &mut [u8] {
        self.data.as_mut()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Padded(u16);

impl Encoding for Padded {
    fn encode(&self) -> impl AsRef<[u8]> {
        self.0.to_le_bytes()
    }
}

impl FromUniform for Padded {
    type Repr = PaddedRepr;

    fn from_uniform(buf: Self::Repr) -> Self {
        Self(u16::from_le_bytes(buf.data))
    }
}

#[derive(Debug, PartialEq, Eq, FromUniform)]
struct HasPaddedField {
    first: Padded,
    second: u8,
}

/// A `Repr` whose slice width disagrees with `size_of::<Repr>()` must panic.
#[test]
#[should_panic(expected = "`FromUniform` derive")]
fn from_uniform_derive_rejects_inconsistent_repr_width() {
    let buffer = <HasPaddedField as FromUniform>::Repr::default();
    let _ = HasPaddedField::from_uniform(buffer);
}

/// Build a `FromUniform::Repr` out of raw bytes, the way the sponge fills it.
fn repr<T: FromUniform>(bytes: &[u8]) -> T::Repr {
    let mut buffer = T::Repr::default();
    buffer.as_mut().copy_from_slice(bytes);
    buffer
}

/// Pin the byte layout of the derived codecs: fields are laid out in
/// declaration order, each at its own width, and skipped fields occupy no
/// bytes on the wire nor in the squeezed representation.
#[test]
fn codec_derive_pins_multi_field_byte_layout() {
    let header = Header {
        tag: 0xAA,
        id: 0x0102_0304,
        cached: 0xDEAD_BEEF,
        nonce: 0x0A0B_0C0D_0E0F_1011,
    };

    // Encoding: 1 + 4 + 8 bytes, little-endian, `cached` omitted.
    let expected = [
        0xAA, // tag
        0x04, 0x03, 0x02, 0x01, // id
        0x11, 0x10, 0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, // nonce
    ];
    assert_eq!(header.encode().as_ref(), &expected);

    // FromUniform: the representation is exactly as wide as the encoding, and
    // consuming those same bytes reconstructs the non-skipped fields.
    assert_eq!(
        core::mem::size_of::<<Header as FromUniform>::Repr>(),
        expected.len()
    );
    let sampled = Header::from_uniform(repr::<Header>(&expected));
    assert_eq!(sampled.tag, header.tag);
    assert_eq!(sampled.id, header.id);
    assert_eq!(sampled.nonce, header.nonce);
    assert_eq!(sampled.cached, 0, "skipped fields are `Default`");

    // A distinct byte pattern, to catch offsets that happen to coincide.
    let shifted = [
        0x01, // tag
        0x02, 0x00, 0x00, 0x00, // id
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // nonce
    ];
    let sampled = Header::from_uniform(repr::<Header>(&shifted));
    assert_eq!((sampled.tag, sampled.id, sampled.nonce), (1, 2, 3));

    // NARG round-trip keeps the same layout.
    let serialized = header.encode();
    assert_eq!(serialized.as_ref(), &expected);
    let reader = NargReader::new(serialized.as_ref());
    let roundtrip = reader.read::<Header>().expect("roundtrip");
    assert_eq!(roundtrip.id, header.id);
    assert!(reader.is_empty());

    // Tuple structs follow the same rules.
    let pair = Pair(0x0102, 0x03, 0xFFFF_FFFF);
    assert_eq!(pair.encode().as_ref(), &[0x02, 0x01, 0x03]);
    assert_eq!(core::mem::size_of::<<Pair as FromUniform>::Repr>(), 3);
    let sampled = Pair::from_uniform(repr::<Pair>(&[0x02, 0x01, 0x03]));
    assert_eq!(sampled, Pair(0x0102, 0x03, 0));
}
