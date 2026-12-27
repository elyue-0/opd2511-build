#include <IOKit/hid/IOHIDInterface.h>
#include "IOHIDEventSource.h"

using Gate = void (IOHIDEventSource::*)();
static_assert(__is_same(decltype(&IOHIDEventSource::lock), Gate));
static_assert(__is_same(decltype(&IOHIDEventSource::unlock), Gate));
using Sync = IOReturn (IOHIDInterface::*)(IOMemoryDescriptor *, IOHIDReportType, UInt32, IOOptionBits);
using Asynchronous = IOReturn (IOHIDInterface::*)(IOMemoryDescriptor *, IOHIDReportType,
    UInt32, IOOptionBits, UInt32, IOHIDInterface::CompletionAction *);
static_assert(__is_same(decltype(static_cast<Sync>(&IOHIDInterface::setReport)), Sync));
static_assert(__is_same(decltype(static_cast<Sync>(&IOHIDInterface::getReport)), Sync));
static_assert(__is_same(decltype(static_cast<Asynchronous>(&IOHIDInterface::setReport)), Asynchronous));
static_assert(__is_same(decltype(static_cast<Asynchronous>(&IOHIDInterface::getReport)), Asynchronous));
