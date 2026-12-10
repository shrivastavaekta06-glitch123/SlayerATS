function testDocsPermission() {
  var doc = DocumentApp.create('AgentATS Permission Test');
  Logger.log('Google Docs permission working: ' + doc.getId());
  DriveApp.getFileById(doc.getId()).setTrashed(true);
}