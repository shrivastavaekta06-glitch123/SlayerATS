/** AgentATS NOVA add-on. Add as a NEW Apps Script file; do not replace Code.gs.
 * Requires existing SHEET_ID, guard_(), trackerSheet_(), bustCache_(),
 * recordStage_(), and the existing authentication token wrapper.
 * Run novaSetup() ONCE as an authorized admin from the Apps Script editor.
 */
function novaSetup() {
  if (!SHEET_ID) throw new Error('SHEET_ID Script Property missing');
  var ss=SpreadsheetApp.openById(SHEET_ID);
  var defs={
    NOVA_Activity:['When','Candidate ID','Action','Details','Actor'],
    NOVA_Offers:['Candidate ID','Req ID','Offer Status','Offered CTC','Expected DOJ','Actual DOJ','Next Follow-up','Notes','Updated At','Updated By']
  };
  Object.keys(defs).forEach(function(name){
    var sh=ss.getSheetByName(name)||ss.insertSheet(name);
    if(sh.getLastRow()===0)sh.getRange(1,1,1,defs[name].length).setValues([defs[name]]).setFontWeight('bold');
  });
  return 'NOVA add-on sheets ready; existing Tracker and Requisitions unchanged.';
}
function novaAuth_(args,role){var g=guard_(args,role||'Recruiter');if(g.error)throw new Error(g.error);return g;}
function novaSheet_(name){var sh=SpreadsheetApp.openById(SHEET_ID).getSheetByName(name);if(!sh)throw new Error('Run novaSetup() once to create '+name);return sh;}
function novaClean_(v){return v instanceof Date?Utilities.formatDate(v,Session.getScriptTimeZone(),'yyyy-MM-dd HH:mm'):String(v==null?'':v);}
function novaCandidateRow_(id){var sh=trackerSheet_(),d=sh.getDataRange().getValues();for(var i=1;i<d.length;i++)if(String(d[i][30]||'')===String(id))return {sheet:sh,row:i+1,v:d[i]};throw new Error('Candidate not found: '+id);}
function novaLog_(id,action,details,actor){novaSheet_('NOVA_Activity').appendRow([new Date(),id,action,details,actor||'Recruiter']);}
function novaSnapshot(){
  var u=novaAuth_(arguments,'Recruiter'),ss=SpreadsheetApp.openById(SHEET_ID),sh=ss.getSheetByName('Tracker');
  var d=sh.getDataRange().getValues(),req=ss.getSheetByName('Requisitions'),r=req?req.getDataRange().getValues():[];
  var candidates=[],roles=[],stageCounts={},sourceCounts={},today=new Date(),overdue=0,offers=0;
  for(var i=1;i<d.length;i++){
    var v=d[i],id=novaClean_(v[30]);if(!id||(!v[1]&&!v[2]))continue;
    var stage=novaClean_(v[6]||'New'),date=v[0] instanceof Date?v[0]:new Date(v[0]);
    if(!isNaN(date.getTime())&&/new|screen|shortlist/i.test(stage)&&today-date>7*86400000)overdue++;
    if(/offer/i.test(stage))offers++;
    stageCounts[stage]=(stageCounts[stage]||0)+1;
    var source=novaClean_(v[4]||'Unknown');sourceCounts[source]=(sourceCounts[source]||0)+1;
    candidates.push({id:id,name:novaClean_(v[1]),email:novaClean_(v[2]),title:novaClean_(v[18]),company:novaClean_(v[17]),location:novaClean_(v[13]),experience:novaClean_(v[19]),skills:novaClean_(v[20]),notice:novaClean_(v[22]),stage:stage,reqId:novaClean_(v[11]),source:source,resume:novaClean_(v[5])});
  }
  for(var j=1;j<r.length;j++)if(r[j][0])roles.push({id:novaClean_(r[j][0]),title:novaClean_(r[j][1]),status:novaClean_(r[j][13]),openings:novaClean_(r[j][9])});
  return {candidates:candidates,roles:roles,metrics:{total:candidates.length,openRoles:roles.filter(function(x){return x.status.toLowerCase()==='open';}).length,offers:offers,followups:overdue,stages:stageCounts,sources:sourceCounts}};
}
function novaMoveStage(id,nextStage){
  var u=novaAuth_(arguments,'Recruiter');id=String(id||'');nextStage=String(nextStage||'').trim();
  var allowed=['Talent Pool','New','Screening','Shortlisted','R1','R2','R3','HR','Offer','Offered','Joined','On Hold','Rejected'];
  if(allowed.indexOf(nextStage)<0)return {error:'Unsupported stage'};
  var lock=LockService.getScriptLock();lock.waitLock(20000);
  try{var c=novaCandidateRow_(id),old=novaClean_(c.v[6]);if(old===nextStage)return {ok:true,stage:nextStage};
    c.sheet.getRange(c.row,7).setValue(nextStage);
    novaLog_(id,'Stage changed',old+' → '+nextStage,u.name||u.email);
    try{recordStage_(id,novaClean_(c.v[1]),nextStage);}catch(e){}
    bustCache_();return {ok:true,stage:nextStage};
  }finally{lock.releaseLock();}
}
function novaActivity(id){
  novaAuth_(arguments,'Recruiter');novaCandidateRow_(id);
  var sh=novaSheet_('NOVA_Activity'),d=sh.getDataRange().getValues(),out=[];
  for(var i=d.length-1;i>=1;i--)if(String(d[i][1])===String(id))out.push({when:novaClean_(d[i][0]),action:novaClean_(d[i][2]),details:novaClean_(d[i][3]),actor:novaClean_(d[i][4])});
  return out.slice(0,100);
}
function novaAddNote(id,note){
  var u=novaAuth_(arguments,'Recruiter');novaCandidateRow_(id);note=String(note||'').trim();
  if(!note||note.length>2000)return {error:'Enter a note (maximum 2000 characters).'};
  novaLog_(id,'Recruiter note',note,u.name||u.email);return {ok:true};
}
function novaGetOffers(){
  novaAuth_(arguments,'Recruiter');var d=novaSheet_('NOVA_Offers').getDataRange().getValues(),out=[];
  for(var i=1;i<d.length;i++)if(d[i][0])out.push({id:novaClean_(d[i][0]),reqId:novaClean_(d[i][1]),status:novaClean_(d[i][2]),ctc:novaClean_(d[i][3]),doj:novaClean_(d[i][4]),actualDoj:novaClean_(d[i][5]),followup:novaClean_(d[i][6]),notes:novaClean_(d[i][7])});
  return out;
}
function novaSaveOffer(o){
  var u=novaAuth_(arguments,'Recruiter');o=o||{};var id=String(o.id||''),c=novaCandidateRow_(id);
  var statuses=['Draft','Approval pending','Released','Accepted','Declined','Joined','On hold'];
  if(statuses.indexOf(o.status)<0)return {error:'Select a valid offer status'};
  var fields=[id,novaClean_(c.v[11]),o.status,String(o.ctc||'').slice(0,80),String(o.doj||'').slice(0,20),String(o.actualDoj||'').slice(0,20),String(o.followup||'').slice(0,20),String(o.notes||'').slice(0,1000),new Date(),u.name||u.email];
  var sh=novaSheet_('NOVA_Offers'),d=sh.getDataRange().getValues(),row=0;
  for(var i=1;i<d.length;i++)if(String(d[i][0])===id){row=i+1;break;}
  if(row)sh.getRange(row,1,1,fields.length).setValues([fields]);else sh.appendRow(fields);
  novaLog_(id,'Offer updated',o.status,u.name||u.email);return {ok:true};
}