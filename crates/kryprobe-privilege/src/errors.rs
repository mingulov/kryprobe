// SPDX-License-Identifier: GPL-3.0-or-later
//! Names of the errors that kernel functions return.

/// Errors that the crypto API and its drivers return.
const NAMES: [(i32, &str); 38] = [
    (libc::EPERM, "EPERM"),
    (libc::ENOENT, "ENOENT"),
    (libc::EINTR, "EINTR"),
    (libc::EIO, "EIO"),
    (libc::ENXIO, "ENXIO"),
    (libc::E2BIG, "E2BIG"),
    (libc::EBADF, "EBADF"),
    (libc::EAGAIN, "EAGAIN"),
    (libc::ENOMEM, "ENOMEM"),
    (libc::EACCES, "EACCES"),
    (libc::EFAULT, "EFAULT"),
    (libc::EBUSY, "EBUSY"),
    (libc::EEXIST, "EEXIST"),
    (libc::ENODEV, "ENODEV"),
    (libc::EINVAL, "EINVAL"),
    (libc::ENOSPC, "ENOSPC"),
    (libc::EDOM, "EDOM"),
    (libc::ERANGE, "ERANGE"),
    (libc::ENAMETOOLONG, "ENAMETOOLONG"),
    (libc::ENOSYS, "ENOSYS"),
    (libc::ENODATA, "ENODATA"),
    (libc::ENOPKG, "ENOPKG"),
    (libc::EPROTO, "EPROTO"),
    (libc::EBADMSG, "EBADMSG"),
    (libc::EOVERFLOW, "EOVERFLOW"),
    (libc::ELIBBAD, "ELIBBAD"),
    (libc::EMSGSIZE, "EMSGSIZE"),
    (libc::EOPNOTSUPP, "EOPNOTSUPP"),
    (libc::ETIMEDOUT, "ETIMEDOUT"),
    (libc::EALREADY, "EALREADY"),
    (libc::EINPROGRESS, "EINPROGRESS"),
    (libc::ECANCELED, "ECANCELED"),
    (libc::ENOKEY, "ENOKEY"),
    (libc::EKEYEXPIRED, "EKEYEXPIRED"),
    (libc::EKEYREVOKED, "EKEYREVOKED"),
    (libc::EKEYREJECTED, "EKEYREJECTED"),
    // Only inside of the kernel, so programs have no name for it.
    (524, "ENOTSUPP"),
    (libc::EHWPOISON, "EHWPOISON"),
];

/// Name of a value that a kernel function returned, such as `EBADMSG`. One
/// without a name here is `errno 123`.
#[must_use]
pub fn name(returned: i32) -> String {
    let error = returned.unsigned_abs();
    let known = NAMES
        .iter()
        .find(|(number, _)| number.unsigned_abs() == error);
    known.map_or_else(|| format!("errno {error}"), |(_, name)| (*name).to_owned())
}

/// Whether [`name`] can give this name.
#[must_use]
pub fn is_name(word: &str) -> bool {
    let number = || word.strip_prefix("errno ")?.parse::<u32>().ok();
    NAMES.iter().any(|(_, known)| *known == word) || number().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_have_the_names_of_the_kernel() {
        assert_eq!(name(-74), "EBADMSG");
        assert_eq!(name(-126), "ENOKEY");
        assert_eq!(name(-524), "ENOTSUPP");
        assert_eq!(name(-1000), "errno 1000");
        assert_eq!(name(i32::MIN), "errno 2147483648");
        for (word, known) in [
            ("EBADMSG", true),
            (&*name(-1000), true),
            ("EBADMESSAGE", false),
            ("ebadmsg", false),
            ("errno x", false),
        ] {
            assert_eq!(is_name(word), known, "{word}");
        }
        let mut numbers = NAMES.map(|(number, _)| number);
        numbers.sort_unstable();
        assert!(numbers.is_sorted_by(|a, b| a < b), "each only once");
    }
}
