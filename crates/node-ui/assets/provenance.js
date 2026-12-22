// Provenance notes (/notes, /notes/correct): an identity's signed public
// note about an NFT, an identity, another note or a link, such as where an
// NFT came from, a confirmation, a correction or a dispute. Its text is kept
// off the chain; the chain keeps its hash and length, its kind and what it
// is about. A wallet in the identity signs a note, and only its author
// corrects or withdraws it. (A release's notes are notes.js, not this.)
export const NOTES_PATH = "/notes";
export const CORRECT_PATH = "/notes/correct";
