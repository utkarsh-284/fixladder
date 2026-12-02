// DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
// The Node half of the notes service. Two planted flaws.

const childProcess = require("child_process");

// PLANTED: sqli-dynamic-query-js. The search term is joined into the SQL text.
function searchNotes(db, term) {
  return db.query("SELECT id, title FROM notes WHERE title LIKE '%" + term + "%'");
}

// PLANTED: child-process-shell-injection. A file name like `a.png; rm -rf /` runs a second command.
function makeThumbnail(fileName) {
  return childProcess.exec("convert -resize 64x64 " + fileName + " thumb.png");
}

module.exports = { searchNotes, makeThumbnail };
