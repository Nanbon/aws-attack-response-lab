-- Investigation queries for Scenario A (leaked key), run in workgroup lab-investigation.
-- Attack day: 2026/12/15 (UTC). Change log_date to look at another day.

-- Q1. Everything lab-dev-ci did, in time order, with source IP and error code.
SELECT eventtime, eventsource, eventname, sourceipaddress, errorcode, awsregion
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND useridentity.username = 'lab-dev-ci'
ORDER BY eventtime;

-- Q2. Every IAM change made by any lab- principal.
SELECT eventtime,
       useridentity.username AS who,
       eventname,
       json_extract_scalar(requestparameters, '$.userName') AS target_user,
       element_at(split(json_extract_scalar(requestparameters, '$.policyArn'), '/'), -1) AS policy,
       errorcode
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND eventsource = 'iam.amazonaws.com'
  AND readonly = 'false'
  AND useridentity.username LIKE 'lab-%'
ORDER BY eventtime;

-- Q3. Which S3 objects were read from the data bucket, and by whom.
SELECT eventtime,
       useridentity.type AS who_type,
       coalesce(useridentity.username, useridentity.sessioncontext.sessionissuer.username) AS who,
       eventname,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
       json_extract_scalar(requestparameters, '$.key') AS object_key,
       sourceipaddress,
       errorcode
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND eventsource = 's3.amazonaws.com'
  AND eventname IN ('GetObject', 'HeadObject')
  AND json_extract_scalar(requestparameters, '$.bucketName') LIKE 'lab-data-%'
ORDER BY eventtime;

-- Q4. Who stopped or changed CloudTrail logging, and when.
SELECT eventtime,
       eventname,
       coalesce(useridentity.username, useridentity.sessioncontext.sessionissuer.username) AS who,
       json_extract_scalar(requestparameters, '$.name') AS trail,
       sourceipaddress,
       errorcode
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND eventsource = 'cloudtrail.amazonaws.com'
  AND eventname IN ('StopLogging', 'StartLogging', 'DeleteTrail', 'UpdateTrail')
ORDER BY eventtime;

-- Q5. Every user and access key created during the attack window.
-- The window starts at the first thing lab-dev-ci did that day.
SELECT eventtime,
       eventname,
       coalesce(useridentity.username, useridentity.sessioncontext.sessionissuer.username) AS who,
       json_extract_scalar(requestparameters, '$.userName') AS new_for_user,
       errorcode
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND eventsource = 'iam.amazonaws.com'
  AND eventname IN ('CreateUser', 'CreateAccessKey')
  AND eventtime >= (
        SELECT min(eventtime)
        FROM lab_investigation.cloudtrail_logs
        WHERE log_date = '2026/12/15'
          AND useridentity.username = 'lab-dev-ci'
      )
ORDER BY eventtime;

-- Q6. Blind spot: every event from anyone around StopLogging.
-- Shows the last event before the trail went quiet and the first one after it came back.
SELECT eventtime,
       eventsource,
       eventname,
       coalesce(useridentity.username, useridentity.sessioncontext.sessionissuer.username) AS who,
       errorcode
FROM lab_investigation.cloudtrail_logs
WHERE log_date = '2026/12/15'
  AND eventtime BETWEEN '2026-12-15T20:37:00Z' AND '2026-12-15T21:30:00Z'
ORDER BY eventtime;

-- Events inside the blind spot are not in the trail's S3 logs.
-- CloudTrail Event history (90 days, management events) still has them.
-- Run these in the Terminal app with the lab-admin profile:
--
-- aws cloudtrail lookup-events --region us-east-1
--   --lookup-attributes AttributeKey=EventName,AttributeValue=StartLogging
--   --start-time 2026-12-15T19:00:00Z --end-time 2026-12-16T00:00:00Z
--   --query 'Events[].[EventTime,EventName,Username]' --output table
--
-- aws cloudtrail lookup-events --region us-east-1
--   --lookup-attributes AttributeKey=EventName,AttributeValue=UpdateAccessKey
--   --start-time 2026-12-15T19:00:00Z --end-time 2026-12-16T00:00:00Z
--   --query 'Events[].[EventTime,EventName,Username]' --output table