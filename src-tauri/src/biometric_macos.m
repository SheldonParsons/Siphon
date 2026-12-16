#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <dispatch/dispatch.h>

// Returns:
//   0  -> verified (Touch ID / Apple Watch / Mac login password)
//   2  -> user cancelled
//  -1  -> device owner authentication unavailable
//   1  -> authentication failed
int siphon_macos_biometric_verify(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *canErr = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;
        if (![ctx canEvaluatePolicy:policy error:&canErr]) {
            return -1;
        }
        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"解锁 Siphon 保险库";
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int result = 1;
        [ctx evaluatePolicy:policy
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            if (success) {
                result = 0;
            } else if (error && (error.code == LAErrorUserCancel ||
                                 error.code == LAErrorSystemCancel ||
                                 error.code == LAErrorAppCancel)) {
                result = 2;
            } else {
                result = 1;
            }
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        return result;
    }
}
