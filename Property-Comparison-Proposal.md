# Observable Property Comparisons to Non-Constants

There are many types of analytics where you want to compare fields between multiple observables, particularly when trying to identify sequences. Consider an analytic which searches for several login events by different users within a short period of time ([CAR-2013-02-008: Simultaneous Logins on a Host](https://car.mitre.org/wiki/CAR-2013-02-008)). The desired STIX pattern for this analytic would look something like the following:

```[user-account:action = 'login'] AS INITIAL FOLLOWEDBY [user-account:action = 'login' AND user-account:user_id != INITIAL:user_id] WITHIN 3600 SECONDS```

More generally, you may also want to make comparisons between fields within the same observable, such as in the following expression:

```[process:pid = process:parent_ref:ppid]```

We propose that STIX add support for these types of expressions.

# Implemention

There are two fundamental components that must be implemented.

### Comparisons to non-constants

As of this writing, object properties can only be compared against constants within Comparison Expressions. To implement both example expressions above, we will need to add support for the non-constants on the right-hand side of the non-comparison expression. More specifically, we need to be able to support an Object Path on the right-hand side of a Comparison Expression.

### 'AS' Operator

As demonstrated in the above examples, we must include an **AS** operator in order to be able to reference the results of a previous Observable Expression and make a comparison. An expression using this operator takes the following form:

```<observation_expression> AS <name> <observation_operator> <observation_expression>```

The second observation expression can then contain Comparison Expressions of the following form:

```<object_path> <comparison_operator> <name>:<property>```

The `<name>:<property>` component is similar to an Object Path, except there is the `<name>` in place of the `<object_type>`, and the `<name>` is a reference to one of the Observables matches by the preceding `<observation_expresson>`. An alternative, slightly less ambiguous syntax could be the following:

```<object_path> <comparison_operator> <name>:<object_path>```
