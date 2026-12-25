pub(crate) use crate::admission::RequestClass;

#[cfg(test)]
#[allow(dead_code)]
impl RequestClass {
    pub(crate) const ALL: [Self; 4] = [Self::List, Self::Link, Self::Mutate, Self::Control];
}
