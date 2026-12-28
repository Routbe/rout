/* Cross-distro reproducibility (wave2 Task B): drop .comment.
   gnu-host and musl-host rust-lld embed different LLD version
   strings in .comment; everything else was byte-identical
   between Debian and Alpine builds. */
SECTIONS { /DISCARD/ : { *(.comment) } }
