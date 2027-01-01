# kestrel-bindgen

Language-agnostic core for Kestrel's `.gir`-driven binding generators.

`kestrel_bindgen_core` holds the shared substrate consumed by kestrel-python and
kestrel-node: the introspection model parsed from Kestrel's GObject-Introspection
`.gir` files, the naming helpers, and the loader. Each binding vendors this
package as a git submodule and layers its own language-specific subclasses,
code generator, and customizations on top via the `Factory` seam.
