/* Stand-in written for Geryon's C parser checks: not Apple's header. */
#ifndef __COREDATA_NSMANAGEDOBJECT_H__
#define __COREDATA_NSMANAGEDOBJECT_H__
#import <Foundation/NSObject.h>
@class NSEntityDescription, NSManagedObjectContext, NSManagedObjectID, NSError;
@interface NSManagedObject : NSObject {
  int _cd_rc;
  unsigned int _cd_stateFlags;
  id _cd_rawData;
  id _cd_entity;
  NSManagedObjectContext *_cd_managedObjectContext;
  NSManagedObjectID *_cd_objectID;
  unsigned int _cd_extraFlags;
  id _cd_observationInfo;
  id *_cd_snapshots;
}
- (id)valueForKey:(NSString *)key;
- (void)setValue:(id)value forKey:(NSString *)key;
@end
typedef struct _NSManagedObjectFlags { unsigned int isFault:1; unsigned int isInserted:1; unsigned int isDeleted:1; unsigned int isUpdated:1; unsigned int reserved:28; } NSManagedObjectFlags;
#endif
