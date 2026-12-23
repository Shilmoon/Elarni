//! JSON read as a closed contract: an object is never read from an array, an enum is a plain string,
//! an optional value is left out and never `null`, and no object names a key twice.
//!
//! serde alone is more lenient. A type that is always closed derives its fields with
//! `remote = "Self"` and gets its traits from [closed_object], [closed_input], [closed_text] or
//! [closed_tagged]; a lenient type is read closed as [Strict].
//! `Type::deserialize` called by name is then the derive's own, lenient one: read such a type through
//! `serde_json` or a field.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::value::StringDeserializer;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, forward_to_deserialize_any};

use crate::policy::non_null_json_object;

/// A struct read from a JSON object only.
macro_rules! closed_input {
    ($($name:ty),+ $(,)?) => {$(
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::deserialize(crate::policy::MapOnlyDeserializer(deserializer))
            }
        }
    )+};
}

/// What the app writes: the derive's `remote = "Self"` leaves the trait to be given.
macro_rules! closed_output {
    ($($name:ty),+ $(,)?) => {$(
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                Self::serialize(self, serializer)
            }
        }
    )+};
}

/// [closed_input] of a struct that is written too.
macro_rules! closed_object {
    ($($name:ty),+ $(,)?) => {
        crate::closed::closed_input!($($name),+);
        crate::closed::closed_output!($($name),+);
    };
}

/// An enum without fields, read from a string only: serde alone also reads `{"name": null}`.
macro_rules! closed_text {
    ($($name:ty),+ $(,)?) => {
        $(impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                Self::deserialize(serde::de::value::StringDeserializer::new(text))
            }
        })+
        crate::closed::closed_output!($($name),+);
    };
}

/// An enum told apart by a key of its object. serde ignores the other keys of a variant without
/// fields (`$bare`), which are refused here.
macro_rules! closed_tagged {
    ($name:ty $(, $bare:pat)?) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                use serde::de::Error;
                let object = crate::policy::non_null_json_object(deserializer)?;
                let with_fields = object.as_object().is_some_and(|object| object.len() > 1);
                let value = Self::deserialize(object).map_err(Error::custom)?;
                if with_fields && (false $(|| matches!(value, $bare))?) {
                    return Err(Error::custom("unexpected field"));
                }
                Ok(value)
            }
        }
        crate::closed::closed_output!($name);
    };
}

/// An enum without fields with its names on the wire, [closed_text].
macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($(#[$vmeta:meta])* $variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(remote = "Self", rename_all = "camelCase")]
        pub enum $name { $($(#[$vmeta])* $variant),+ }
        crate::closed::closed_text!($name);
    };
}

/// A struct read and written as a [closed_object].
macro_rules! closed_struct {
    ($(#[$meta:meta])* pub struct $name:ident { $($fields:tt)* }) => {
        $(#[$meta])*
        #[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $($fields)* }
        crate::closed::closed_object!($name);
    };
}

/// Debug output without any value of the type.
macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}

pub(crate) use {
    closed_input, closed_object, closed_output, closed_struct, closed_tagged, closed_text,
    redacted_debug, string_enum,
};

/// A lenient `T` read closed, with everything in it.
#[derive(Clone, Default)]
pub(crate) struct Strict<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Strict<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(Closed(deserializer)).map(Self)
    }
}

/// An optional field read as [Strict].
pub(crate) fn some_strict<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(Closed(deserializer)).map(Some)
}

/// A deserializer, visitor, seed or access whose values are read closed.
struct Closed<T>(T);

macro_rules! forward {
    ($($method:ident)+) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            self.0.$method(visitor)
        }
    )+};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Closed<D> {
    type Error = D::Error;

    // A `Value` is a server, a profile or a DNS section: an object, whose own nulls the core reads.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        let object = non_null_json_object(self.0)?;
        object.deserialize_any(visitor).map_err(de::Error::custom)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        visitor.visit_enum(StringDeserializer::new(String::deserialize(self.0)?))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_seq(Closed(visitor))
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_map(Closed(visitor))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.deserialize_map(visitor)
    }

    forward! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_f32
        deserialize_f64 deserialize_char deserialize_str deserialize_string
        deserialize_identifier deserialize_ignored_any
    }

    forward_to_deserialize_any! { i128 u128 bytes byte_buf unit unit_struct tuple tuple_struct }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Closed<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.expecting(f)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, items: A) -> Result<V::Value, A::Error> {
        self.0.visit_seq(Closed(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, entries: A) -> Result<V::Value, A::Error> {
        let keys = BTreeSet::new();
        self.0.visit_map(ClosedEntries { entries, keys })
    }
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Closed<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<S::Value, D::Error> {
        self.0.deserialize(Closed(deserializer))
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Closed<A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        self.0.next_element_seed(Closed(seed))
    }
}

struct ClosedEntries<A> {
    entries: A,
    keys: BTreeSet<String>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for ClosedEntries<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        let Some(key) = self.entries.next_key::<String>()? else {
            return Ok(None);
        };
        if !self.keys.insert(key.clone()) {
            return Err(de::Error::custom("duplicate object key"));
        }
        seed.deserialize(StringDeserializer::new(key)).map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        self.entries.next_value_seed(Closed(seed))
    }
}
