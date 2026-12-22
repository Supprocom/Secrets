namespace UnnecessaryGuardGuard;

/// <summary>Marks a method that reads data from outside the program.</summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Constructor)]
internal sealed class GuardBoundaryAttribute : Attribute;
