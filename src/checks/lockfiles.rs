//! Which dependencies the application has locked.

use std::collections::HashSet;

use serde_json::Value;

use crate::finding::{Dependency, Ecosystem};

/// The crates from crates.io in a `Cargo.lock`. Path and Git dependencies are left out, because
/// advisories are filed against published crates.
pub(crate) fn crates_in(cargo_lock: &str) -> Vec<Dependency> {
    let mut crates = Vec::new();

    for package in cargo_lock.split("[[package]]").skip(1) {
        let value_of = |key: &str| {
            package
                .lines()
                .find_map(|line| line.trim().strip_prefix(key)?.trim().strip_prefix('='))
                .map(|value| value.trim().trim_matches('"').to_owned())
        };

        if let (Some(name), Some(version), Some(source)) =
            (value_of("name"), value_of("version"), value_of("source"))
            && source.contains("crates.io-index")
        {
            crates.push(Dependency {
                ecosystem: Ecosystem::Crates,
                name,
                version,
            });
        }
    }

    crates
}

/// The packages in a `package-lock.json`, in any of its formats.
pub(crate) fn packages_in(package_lock: &str) -> laravel::Result<Vec<Dependency>> {
    let lock: Value = serde_json::from_str(package_lock)?;
    let mut seen = HashSet::new();
    let mut packages = Vec::new();
    let mut add = |name: &str, entry: &Value| {
        let linked = entry["link"].as_bool().unwrap_or(false);

        if let Some(version) = entry["version"]
            .as_str()
            .filter(|_| !linked && !name.is_empty())
            && seen.insert((name.to_owned(), version.to_owned()))
        {
            packages.push(Dependency {
                ecosystem: Ecosystem::Npm,
                name: name.to_owned(),
                version: version.to_owned(),
            });
        }
    };

    // Formats 2 and 3 list every installed package by its path, such as `node_modules/a/node_modules/b`.
    for (path, entry) in lock["packages"].as_object().into_iter().flatten() {
        let name = path
            .rsplit_once("node_modules/")
            .map_or("", |(_, name)| name);
        add(name, entry);
    }

    // Format 1 nests each package's own dependencies inside it.
    let mut nested: Vec<&Value> = vec![&lock["dependencies"]];
    while let Some(dependencies) = nested.pop() {
        for (name, entry) in dependencies.as_object().into_iter().flatten() {
            add(name, entry);
            nested.push(&entry["dependencies"]);
        }
    }

    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_published_crates_are_read_from_a_cargo_lock() {
        let crates = crates_in(
            r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["time"]

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca8a50ef2360fbd1eeb0ecd46795a87a19024eb4b53c5dc916ca1fd95fe62438"

[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://github.com/example/forked#0123456"
"#,
        );

        assert_eq!(crates.len(), 1);
        assert_eq!(
            (crates[0].name.as_str(), crates[0].version.as_str()),
            ("time", "0.1.43")
        );
    }

    #[test]
    fn packages_are_read_from_every_lock_format() -> laravel::Result<()> {
        let current = packages_in(
            r#"{ "lockfileVersion": 3, "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/lodash": { "version": "4.17.15" },
                "node_modules/@scope/tool/node_modules/lodash": { "version": "4.17.21" },
                "node_modules/local": { "link": true, "resolved": "packages/local" }
            } }"#,
        )?;
        let first = packages_in(
            r#"{ "lockfileVersion": 1, "dependencies": {
                "lodash": { "version": "4.17.15", "dependencies": { "nested": { "version": "2.0.0" } } }
            } }"#,
        )?;

        let named = |packages: &[Dependency]| -> Vec<String> {
            packages
                .iter()
                .map(|package| format!("{}@{}", package.name, package.version))
                .collect()
        };
        assert_eq!(named(&current), ["lodash@4.17.15", "lodash@4.17.21"]);
        assert_eq!(named(&first), ["lodash@4.17.15", "nested@2.0.0"]);

        Ok(())
    }
}
