function testCalendarPermission() {
  var calendars = Calendar.CalendarList.list({
    maxResults: 1
  });
  Logger.log("Calendar permission successful");
}