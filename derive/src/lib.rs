#![cfg_attr(docsrs, feature(doc_cfg))]

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{parse_macro_input, parse_quote, Data, DeriveInput, Member, Result, Type};

/// One field of the deriving struct, with the member it is reached by.
///
/// [`Member`] is what lets named and tuple structs share every code path in
/// this crate. `self.#member` reads `self.field` and `self.0` alike, and braced
/// construction — `Self { #member: .. }` — builds a tuple struct as readily as
/// a named one. The field-less case falls out for free: `Self {}` constructs a
/// unit struct.
struct StructField<'a> {
    member: Member,
    ty: &'a Type,
    /// Set by `#[spongefish(skip)]`: the field is left out of every map, and
    /// filled with `Default::default()` on the way back.
    skip: bool,
}

/// The deriving struct's fields, in declaration order.
///
/// Errors if the input is not a struct, or if a field carries a malformed
/// `#[spongefish(..)]`.
fn struct_fields<'a>(input: &'a DeriveInput, derive: &str) -> Result<Vec<StructField<'a>>> {
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            format!("{derive} can only be derived for structs"),
        ));
    };

    data.fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let member = field
                .ident
                .clone()
                .map_or_else(|| Member::Unnamed(syn::Index::from(index)), Member::Named);
            Ok(StructField {
                member,
                ty: &field.ty,
                skip: has_skip_attribute(&field.attrs)?,
            })
        })
        .collect()
}

/// The types that must be bounded for an impl to hold: every field that
/// the generated maps actually touch, and no others.
///
/// A skipped field is untouched by the generated code, so bounding it would
/// reject types the derive can perfectly well handle.
fn bounded_types<'a>(fields: &'a [StructField<'a>]) -> Vec<&'a Type> {
    fields
        .iter()
        .filter(|field| !field.skip)
        .map(|field| field.ty)
        .collect()
}

/// The types that need `Default` because skipped fields are constructed with
/// `Default::default()` by the generated decoding implementations.
fn defaulted_types<'a>(fields: &'a [StructField<'a>]) -> Vec<&'a Type> {
    fields
        .iter()
        .filter(|field| field.skip)
        .map(|field| field.ty)
        .collect()
}

/// Wrap `items` in an impl of `trait_path` for the deriving type, adding a
/// `#ty: #trait_path` predicate for each of `bounded`.
fn impl_block(
    input: &DeriveInput,
    trait_path: &TokenStream2,
    bounded: &[&Type],
    defaulted: &[&Type],
    items: &TokenStream2,
) -> TokenStream2 {
    let name = &input.ident;
    let mut generics = input.generics.clone();

    if !bounded.is_empty() {
        let where_clause = generics.make_where_clause();
        for ty in bounded {
            where_clause.predicates.push(parse_quote!(#ty: #trait_path));
        }
    }
    if !defaulted.is_empty() {
        let where_clause = generics.make_where_clause();
        for ty in defaulted {
            where_clause
                .predicates
                .push(parse_quote!(#ty: ::core::default::Default));
        }
    }

    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();
    quote! {
        impl #impl_generics #trait_path for #name #ty_generics #where_clause {
            #items
        }
    }
}

/// The compile-time width reserved for a field inside the derived `Repr`.
///
/// `FromUniform` exposes no associated constant for the length of its `Repr`, and
/// `AsMut::as_mut(..).len()` — the width the sponge actually fills — is not a
/// const expression, so the buffer size must be spelled with `size_of`. The
/// generated `from_uniform` checks at run time that the two agree (see
/// [`from_uniform_field_expr`]).
fn field_repr_size(field_type: &Type) -> TokenStream2 {
    quote! {
        ::core::mem::size_of::<<#field_type as ::spongefish::FromUniform>::Repr>()
    }
}

/// Sample one field out of `bytes`, advancing the shared `offset` cursor.
///
/// The width comes from `AsMut::<[u8]>::as_mut(..).len()`.
///
/// # Panics
///
/// The bounds check will panic if `Repr` is a slice whose length disagrees with its `size_of`.
fn from_uniform_field_expr(field_type: &Type) -> TokenStream2 {
    quote! {
        {
            let mut field_buf: <#field_type as ::spongefish::FromUniform>::Repr =
                ::core::default::Default::default();
            let field_size = ::core::convert::AsMut::<[u8]>::as_mut(&mut field_buf).len();
            let start = offset;
            let end = start + field_size;
            assert!(
                end <= bytes.len(),
                "`FromUniform` derive: field representation is wider than the derived buffer; \
                 `Repr` must satisfy `size_of::<Repr>() == Repr::default().as_mut().len()`"
            );
            ::core::convert::AsMut::<[u8]>::as_mut(&mut field_buf)
                .copy_from_slice(&bytes[start..end]);
            offset = end;
            <#field_type as ::spongefish::FromUniform>::from_uniform(field_buf)
        }
    }
}

fn generate_encoding_impl(input: &DeriveInput) -> Result<TokenStream2> {
    let fields = struct_fields(input, "Encoding")?;
    let bounded = bounded_types(&fields);

    let field_encodings = fields.iter().filter(|field| !field.skip).map(|field| {
        let member = &field.member;
        let field_type = field.ty;
        quote! {
            output.extend_from_slice(::core::convert::AsRef::<[u8]>::as_ref(
                &<#field_type as ::spongefish::Encoding>::encode(&self.#member),
            ));
        }
    });

    let trait_path = quote!(::spongefish::Encoding);
    Ok(impl_block(
        input,
        &trait_path,
        &bounded,
        &[],
        &quote! {
            fn encode(&self) -> impl ::core::convert::AsRef<[u8]> {
                // Sized up front from the struct's own width. That is only a
                // hint — a field whose encoding is wider or narrower than
                // its in-memory size just makes the vector grow or over-
                // reserve — but for the fixed-width codecs that carry
                // prover messages it is exact, which turns several
                // reallocations per message into one allocation.
                let mut output = ::spongefish::__private::Vec::with_capacity(
                    ::core::mem::size_of::<Self>(),
                );
                #(#field_encodings)*
                output
            }
        },
    ))
}

fn generate_from_uniform_impl(input: &DeriveInput) -> Result<TokenStream2> {
    let fields = struct_fields(input, "FromUniform")?;
    let bounded = bounded_types(&fields);
    let defaulted = defaulted_types(&fields);

    let field_inits = fields.iter().map(|field| {
        let member = &field.member;
        if field.skip {
            return quote!(#member: ::core::default::Default::default(),);
        }
        let from_uniform_field = from_uniform_field_expr(field.ty);
        quote!(#member: #from_uniform_field,)
    });

    let size_components = bounded.iter().copied().map(field_repr_size);
    let size_calc = if bounded.is_empty() {
        quote!(0usize)
    } else {
        quote!(#(#size_components)+*)
    };

    // Fields are read in declaration order from a single `offset` cursor, so
    // the offsets and the buffer size can never drift apart silently: the final
    // check pins the total to the buffer length.
    let body = if bounded.is_empty() {
        quote! {
            let _ = buf;
            Self { #(#field_inits)* }
        }
    } else {
        quote! {
            // Keep the preimage in its wiping owner instead of copying it
            // into an unprotected array on the stack.
            let bytes = ::core::convert::AsRef::as_ref(&buf);
            let mut offset = 0usize;
            let value = Self { #(#field_inits)* };
            assert_eq!(
                offset,
                bytes.len(),
                "`FromUniform` derive: field representations do not cover the derived buffer; \
                 every `Repr` must satisfy `size_of::<Repr>() == Repr::default().as_mut().len()`"
            );
            value
        }
    };

    let trait_path = quote!(::spongefish::FromUniform);
    Ok(impl_block(
        input,
        &trait_path,
        &bounded,
        &defaulted,
        &quote! {
            type Repr = ::spongefish::ByteArray<{ #size_calc }>;

            fn from_uniform(buf: Self::Repr) -> Self {
                #body
            }
        },
    ))
}

fn generate_from_narg_impl(input: &DeriveInput) -> Result<TokenStream2> {
    let fields = struct_fields(input, "FromNarg")?;
    let bounded = bounded_types(&fields);
    let defaulted = defaulted_types(&fields);

    let field_inits = fields.iter().map(|field| {
        let member = &field.member;
        if field.skip {
            return quote!(#member: ::core::default::Default::default(),);
        }
        let field_type = field.ty;
        quote! {
            #member: ::spongefish::NargReader::read::<#field_type>(reader)?,
        }
    });

    let trait_path = quote!(::spongefish::FromNarg);
    Ok(impl_block(
        input,
        &trait_path,
        &bounded,
        &defaulted,
        &quote! {
            fn from_narg(
                reader: &::spongefish::NargReader<'_>,
            ) -> ::core::result::Result<Self, ::spongefish::VerificationError> {
                // A unit struct, or one whose every field is skipped,
                // reads nothing at all.
                let _ = &reader;
                ::core::result::Result::Ok(Self { #(#field_inits)* })
            }
        },
    ))
}

fn generate_unit_impl(input: &DeriveInput) -> Result<TokenStream2> {
    let fields = struct_fields(input, "Unit")?;
    let bounded = bounded_types(&fields);

    let zero_fields = fields.iter().map(|field| {
        let member = &field.member;
        if field.skip {
            return quote!(#member: ::core::default::Default::default(),);
        }
        let field_type = field.ty;
        quote!(#member: <#field_type as ::spongefish::Unit>::ZERO,)
    });

    let trait_path = quote!(::spongefish::Unit);
    Ok(impl_block(
        input,
        &trait_path,
        &bounded,
        &[],
        &quote! {
            const ZERO: Self = Self { #(#zero_fields)* };
        },
    ))
}

/// Turn a generated impl into tokens, reporting failure as a `compile_error!`
/// on the offending span rather than as a proc-macro panic.
fn expand(generated: Result<TokenStream2>) -> TokenStream {
    TokenStream::from(generated.unwrap_or_else(syn::Error::into_compile_error))
}

/// Derive [`Encoding`](https://docs.rs/spongefish/latest/spongefish/trait.Encoding.html) for structs.
///
/// Fields marked with `#[spongefish(skip)]` are omitted from the encoding.
/// Any other `#[spongefish(..)]` form is a compile error.
///
/// # Security
///
/// Skip only values that are recomputable, or genuinely irrelevant to the statement being proven.
///
/// A skipped field is not bound by the Fiat-Shamir transformation, and therefore is never part of
/// the inputs to the random oracle, nor of the NARG string.
///
/// ```
/// use spongefish::Encoding;
/// # use spongefish_derive::Encoding;
///
/// #[derive(Encoding)]
/// struct Rgb {
///     r: u8,
///     g: u8,
///     b: u8,
/// }
///
/// let colors = Rgb { r: 1, g: 2, b: 3 };
/// let data = colors.encode();
/// assert_eq!(data.as_ref(), [1, 2, 3]);
/// ```
#[proc_macro_derive(Encoding, attributes(spongefish))]
pub fn derive_encoding(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(generate_encoding_impl(&input))
}

/// Derive macro for the [`FromUniform`](https://docs.rs/spongefish/latest/spongefish/trait.FromUniform.html) trait.
///
/// Generate an implementation that samples struct fields sequentially from a fixed-size buffer.
/// Fields can be skipped using `#[spongefish(skip)]`.
#[proc_macro_derive(FromUniform, attributes(spongefish))]
pub fn derive_from_uniform(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(generate_from_uniform_impl(&input))
}

/// Derive macro for the [`FromNarg`](https://docs.rs/spongefish/latest/spongefish/trait.FromNarg.html) trait.
///
/// Generate an implementation that parses struct fields sequentially from the NARG string.
/// Fields can be skipped using `#[spongefish(skip)]`.
/// Parsing returns `VerificationError` on failure; use `NargReader::read` to
/// reject poisoned readers and automatically record nested field errors.
#[proc_macro_derive(FromNarg, attributes(spongefish))]
pub fn derive_from_narg(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(generate_from_narg_impl(&input))
}

/// Derive macro that generates [`Encoding`](https://docs.rs/spongefish/latest/spongefish/trait.Encoding.html),
/// [`FromUniform`](https://docs.rs/spongefish/latest/spongefish/trait.FromUniform.html), and
/// [`FromNarg`](https://docs.rs/spongefish/latest/spongefish/trait.FromNarg.html) in one go.
#[proc_macro_derive(Codec, attributes(spongefish))]
pub fn derive_codec(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand((|| {
        let encoding = generate_encoding_impl(&input)?;
        let from_uniform = generate_from_uniform_impl(&input)?;
        let from_narg = generate_from_narg_impl(&input)?;
        Ok(quote! {
            #encoding
            #from_uniform
            #from_narg
        })
    })())
}

/// Derive [`Unit`](https://docs.rs/spongefish/latest/spongefish/trait.Unit.html) for structs.
///
/// ```
/// use spongefish::Unit;
/// # use spongefish_derive::Unit;
///
/// #[derive(Clone, Unit)]
/// struct Rgb {
///     r: u8,
///     g: u8,
///     b: u8,
/// }
///
/// assert_eq!((Rgb::ZERO.r, Rgb::ZERO.g, Rgb::ZERO.b), (0, 0, 0));
/// ```
#[proc_macro_derive(Unit, attributes(spongefish))]
pub fn derive_unit(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(generate_unit_impl(&input))
}

/// Whether a field carries `#[spongefish(skip)]`.
///
/// # Errors
///
/// Any `#[spongefish(..)]` that is not exactly `skip` is a compile error in the
/// deriving crate, reported on the attribute itself.
///
/// # Security
///
/// Dropping a field from the encoding map is security-relevant, so it must be
/// spelled out rather than inferred from an attribute that failed to parse:
/// `#[spongefish()]` parses zero nested metas, and a misspelling like
/// `#[spongefish(skpi)]` names no option at all. Neither may be read as "skip",
/// and neither may be silently ignored. See [`spongefish::Encoding`].
fn has_skip_attribute(attrs: &[syn::Attribute]) -> Result<bool> {
    for attr in attrs {
        if !attr.path().is_ident("spongefish") {
            continue;
        }

        let mut skip = false;
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("skip") {
                skip = true;
                Ok(())
            } else {
                Err(meta.error("unknown `spongefish` option; expected `skip`"))
            }
        })?;

        if !skip {
            return Err(syn::Error::new_spanned(
                attr,
                "empty `#[spongefish(..)]`: write `#[spongefish(skip)]` or remove the attribute",
            ));
        }
        return Ok(true);
    }

    Ok(false)
}
